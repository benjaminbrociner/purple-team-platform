"""Validation API (http://127.0.0.1:8082): gap analysis, rule adoption, incidents, entities, cases.

Every request needs the per-install API token (common/auth.py, checked in common/web.py).
"""

import asyncio
import json
import os
import shutil
from datetime import datetime, timezone

import aiohttp
from aiohttp import web

from common.auth import load_or_create_token, token_path
from common.config import AI_MODEL, AI_BASE_URL
from common.web import BIND_HOST, cors_and_json_guard, json_body

REPORT_PATH = "data/validation/gap_report.json"
RULES_DIR = "rules/drafts"
HISTORY_PATH = "data/validation/history.jsonl"
RULE_EXTENSIONS = (".yml", ".xml", ".txt")

analysis_process = None
analysis_log = None
analysis_starting = False   # set before the first await so a double-click can't start two runners

# State of the current/last rule deployment (adopt or remove), shown live on the HUD.
deploy_state = {"running": False, "action": None, "technique": None, "log": [], "ok": None, "finished_at": None}


ACTIVE_EXERCISE = "data/offensive/active_exercise.json"


def _blind_exercise():
    """The unrevealed blind exercise, if any (written by offensive/operations.py)."""
    try:
        with open(ACTIVE_EXERCISE) as f:
            return json.load(f)
    except (OSError, json.JSONDecodeError):
        return None


def _hide_attribution(inc):
    """During a blind exercise, don't say which detections were the platform's own simulation."""
    a = inc.get("attribution") or {}
    inc["attribution"] = {"matched": 0, "tagged": a.get("tagged", 0), "window_s": a.get("window_s"),
                          "simulated": False, "partial": False, "hidden": True}
    inc["sim_new_alert_ids"] = []
    for m in inc.get("members") or []:
        m["simulated"] = False
    return inc


async def exercise_active(request):
    ex = _blind_exercise()
    return web.json_response({"active": bool(ex), **(ex or {})})


async def get_dashboard_data(request):
    blind = _blind_exercise()
    if blind:   # validation results would list exactly which techniques just ran
        return web.json_response({"blind_exercise": blind, "report": {}, "rules": [], "history": [],
                                  "is_analyzing": False, "adopted": {}, "deploy": {}, "decisions": {}})
    report = {"total_emulations": 0, "detected_count": 0, "gap_count": 0, "results": [], "ai_errors": []}
    if os.path.exists(REPORT_PATH):
        try:
            with open(REPORT_PATH, "r") as f:
                report = json.load(f)
        except (json.JSONDecodeError, OSError):
            pass

    rules = []
    if os.path.exists(RULES_DIR):
        for filename in sorted(os.listdir(RULES_DIR)):
            if filename.endswith(RULE_EXTENSIONS):
                try:
                    with open(os.path.join(RULES_DIR, filename), "r") as f:
                        rules.append({"filename": filename, "content": f.read()})
                except OSError:
                    pass

    history = []
    if os.path.exists(HISTORY_PATH):
        with open(HISTORY_PATH) as f:
            for line in f.readlines()[-30:]:
                try:
                    history.append(json.loads(line))
                except json.JSONDecodeError:
                    pass

    from validation.wazuh_deploy import adopted_techniques
    from validation.decisions import load as load_decisions
    is_running = analysis_starting or (analysis_process is not None and analysis_process.returncode is None)
    return web.json_response({"report": report, "rules": rules, "history": history, "is_analyzing": is_running,
                              "adopted": adopted_techniques(), "deploy": deploy_state,
                              "decisions": load_decisions()})


async def start_analysis(extra_args=(), extra_env=None):
    global analysis_process, analysis_log, analysis_starting
    analysis_starting = True
    try:
        await _spawn_analysis(extra_args, extra_env)
    finally:
        analysis_starting = False


async def _spawn_analysis(extra_args, extra_env):
    global analysis_process, analysis_log
    cwd = os.path.abspath(".")
    python_bin = os.path.join(cwd, ".venv", "bin", "python")
    if not os.path.exists(python_bin):
        python_bin = "python3"
    env = os.environ.copy()
    env["PYTHONPATH"] = cwd
    env.update(extra_env or {})
    os.makedirs("data/validation", exist_ok=True)
    if analysis_log:
        analysis_log.close()
    analysis_log = open("data/validation/runner_debug.log", "w")
    analysis_process = await asyncio.create_subprocess_exec(
        python_bin, "-m", "validation.runner", *extra_args,
        stdout=analysis_log, stderr=asyncio.subprocess.STDOUT, cwd=cwd, env=env,
    )


async def trigger_run(request):
    if _blind_exercise():
        return web.json_response({"status": "error", "message": "A blind exercise is in progress: the gap analysis "
                                  "would reveal which techniques ran. Submit or reveal it first (Operations page)."}, status=409)
    busy = _busy_response()
    if busy:
        return busy
    try:
        await start_analysis()
        return web.json_response({"status": "started"})
    except Exception as e:
        return web.json_response({"status": "error", "message": str(e)}, status=500)


async def reset_data(request):
    """Clears the execution log, the gap report and drafted rules.

    Keeps the alert DB and the run history (the coverage trend)."""
    busy = _busy_response()
    if busy:
        return busy
    try:
        for path in ("data/offensive/execution_log.json", REPORT_PATH):
            if os.path.exists(path):
                open(path, "w").close()
        if os.path.exists(RULES_DIR):
            for name in os.listdir(RULES_DIR):
                fp = os.path.join(RULES_DIR, name)
                if os.path.isfile(fp):
                    os.remove(fp)
        return web.json_response({"status": "success"})
    except Exception as e:
        return web.json_response({"status": "error", "message": str(e)}, status=500)


async def analyze_rule(request):
    data = await json_body(request)
    prompt = (
        "You are a Senior Detection Engineer.\n"
        f"Review the following detection rule:\n{data.get('rule_content', '')}\n\n"
        "Identify potential drawbacks, false positive risks, or performance impacts of deploying this rule "
        "in a production SIEM. Keep it to one short, concise paragraph."
    )
    payload = {"model": AI_MODEL, "messages": [{"role": "user", "content": prompt}],
               "temperature": 0.2, "max_tokens": 256}
    try:
        async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=120)) as session:
            async with session.post(f"{AI_BASE_URL}/chat/completions", json=payload) as resp:
                result = await resp.json(content_type=None)
                return web.json_response({"analysis": result["choices"][0]["message"]["content"].strip()})
    except Exception as e:
        return web.json_response({"analysis": f"AI engine offline or failed: {type(e).__name__}: {e}"})


# ------------------------------------------------------------------ rule adoption

def _draft_technique(filename: str):
    from validation.runner import catalog
    cat = catalog()
    key = filename[: -len("_auto_wazuh.xml")]
    tech = next((t for t in cat if t.replace(".", "_").lower() == key), None)
    return tech, cat.get(tech, {})


def _run_deploy(action: str, technique: str, fn):
    """Runs a blocking deploy function in a thread and records its log."""
    deploy_state.update(running=True, action=action, technique=technique, log=[], ok=None, finished_at=None)
    log = deploy_state["log"].append

    async def runner():
        try:
            deploy_state["ok"] = await asyncio.to_thread(fn, log)
        except Exception as e:
            log(f"Error: {type(e).__name__}: {e}")
            deploy_state["ok"] = False
        finally:
            deploy_state["running"] = False
            deploy_state["finished_at"] = datetime.now(timezone.utc).isoformat()

    asyncio.get_running_loop().create_task(runner())


def _busy_response():
    if deploy_state["running"]:
        return web.json_response({"status": "busy", "message": "Another deployment is running."}, status=409)
    if analysis_starting or (analysis_process is not None and analysis_process.returncode is None):
        return web.json_response({"status": "busy", "message": "Wait for the gap analysis to finish."}, status=409)
    return None


async def adopt_rule(request):
    busy = _busy_response()
    if busy:
        return busy
    filename = os.path.basename(str((await json_body(request)).get("filename", "")))
    path = os.path.join(RULES_DIR, filename)
    if not filename.endswith("_auto_wazuh.xml") or not os.path.isfile(path):
        return web.json_response({"status": "error", "message": "Unknown Wazuh draft."}, status=400)
    tech, info = _draft_technique(filename)
    if not tech:
        return web.json_response({"status": "error", "message": "Draft doesn't belong to a catalog technique."}, status=400)

    def work(log):
        from common.wazuh_api import WazuhAPI
        from validation.runner import test_wazuh_draft
        from validation.wazuh_deploy import adopt
        api = WazuhAPI()
        with open(path) as f:
            xml = f.read()
        log(f"Re-testing {filename} in Wazuh before deploying...")
        t = test_wazuh_draft(api, tech, xml, info.get("sample_argv"), info.get("variant_argv"))
        log(f"Test result: {t['status']} - {t.get('detail', '')}")
        if t["status"] != "fires":
            log("Not deployed: only drafts that fire on the technique and its variants, "
                "with no false positives, can be deployed. Fix the draft by hand instead.")
            return False
        note = f"tested: {len(t['fired_on'])} sample(s), {len(info.get('variant_argv') or [])} variant(s), 0 FPs"
        from validation import decisions
        previous = decisions.load().get(tech)
        if previous:
            decisions.clear(tech)
            log(f"{tech} was kept undetected; you chose to add the rule, so that decision is cleared.")
        ok = False
        try:
            ok = adopt(api, tech, xml, note, log=log)
        finally:
            if not ok and previous:
                decisions.put(tech, previous)   # same reason and date as before
                log(f"Restored your 'keep undetected' decision for {tech}.")
        if not ok:
            return False
        # The rule is live now. Archive the draft files (best effort) and keep the Sigma version.
        try:
            os.makedirs(os.path.join(RULES_DIR, "adopted"), exist_ok=True)
            base = filename[: -len("_wazuh.xml")]
            for name in os.listdir(RULES_DIR):
                if name.startswith(base) and os.path.isfile(os.path.join(RULES_DIR, name)):
                    if name.endswith(".yml"):
                        os.makedirs("rules/sigma", exist_ok=True)
                        shutil.copy(os.path.join(RULES_DIR, name), os.path.join("rules/sigma", f"{tech.lower().replace('.', '_')}.yml"))
                    os.replace(os.path.join(RULES_DIR, name), os.path.join(RULES_DIR, "adopted", name))
        except OSError as e:
            log(f"(Rule deployed; could not archive the draft files: {e})")
        log(f"Done. Re-run {tech} from the Offensive HUD to see the new rule fire.")
        return True

    _run_deploy("adopt", tech, work)
    return web.json_response({"status": "started", "technique": tech})


async def remove_rule(request):
    busy = _busy_response()
    if busy:
        return busy
    tech = str((await json_body(request)).get("technique", ""))
    from validation.wazuh_deploy import adopted_techniques
    if tech not in adopted_techniques():
        return web.json_response({"status": "error", "message": f"No adopted rule for {tech}."}, status=400)

    def work(log):
        from common.wazuh_api import WazuhAPI
        from validation.wazuh_deploy import remove_adopted
        return remove_adopted(WazuhAPI(), tech, log=log)

    _run_deploy("remove", tech, work)
    return web.json_response({"status": "started", "technique": tech})


async def set_decision(request):
    """{"technique": "T1049", "decision": "keep_undetected" | "decide_again", "reason": "..."}"""
    from validation import decisions
    from validation.runner import catalog
    body = await json_body(request)
    tech, decision = str(body.get("technique", "")), body.get("decision")
    if tech not in catalog():
        return web.json_response({"status": "error", "message": f"Unknown technique {tech!r}."}, status=400)
    if decision == "keep_undetected":
        from validation.wazuh_deploy import adopted_techniques
        if tech in adopted_techniques():
            return web.json_response({"status": "error", "message": f"{tech} has a deployed rule; remove it first."}, status=400)
        entry = decisions.keep_undetected(tech, str(body.get("reason", "")))
        return web.json_response({"status": "ok", "technique": tech, "decision": entry})
    if decision == "decide_again":
        decisions.clear(tech)
        return web.json_response({"status": "ok", "technique": tech, "decision": None})
    return web.json_response({"status": "error", "message": "decision must be keep_undetected or decide_again"}, status=400)


async def redraft(request):
    """Discards a technique's proposed rule and asks the AI for a new one (higher temperature)."""
    busy = _busy_response()
    if busy:
        return busy
    from validation.runner import catalog, draft_base
    tech = str((await json_body(request)).get("technique", ""))
    if tech not in catalog():
        return web.json_response({"status": "error", "message": f"Unknown technique {tech!r}."}, status=400)
    base = os.path.basename(draft_base(tech))
    for name in (os.listdir(RULES_DIR) if os.path.isdir(RULES_DIR) else []):
        if (name.startswith(base + ".") or name.startswith(base + "_")) and os.path.isfile(os.path.join(RULES_DIR, name)):
            os.remove(os.path.join(RULES_DIR, name))
    await start_analysis(("--only", tech), {"RULE_TEMPERATURE": "0.7"})
    return web.json_response({"status": "started", "technique": tech})


async def incident_report(request):
    """Markdown incident write-up for an alert id or technique (SOC analyst artifact)."""
    key = request.query.get("key", "")
    if not key:
        return web.json_response({"error": "key required"}, status=400)
    try:
        from validation.incident_report import build
        return web.json_response({"markdown": build(key, include_execution=not _blind_exercise())})
    except Exception as e:
        return web.json_response({"error": f"{type(e).__name__}: {e}"}, status=500)


def _clamp(request, name, default, lo, hi):
    try:
        return max(lo, min(hi, int(request.query.get(name, default))))
    except (TypeError, ValueError):
        return default


async def incidents(request):
    """Correlated incidents (attack sessions). Lightweight list, members stripped."""
    try:
        from defensive.correlation import build_incidents
        hours = _clamp(request, "hours", 168, 1, 24 * 30)
        gap = _clamp(request, "gap", 10, 1, 240)
        incs = build_incidents(hours=hours, gap_minutes=gap)
        summary = [{k: v for k, v in i.items() if k != "members"} for i in incs]
        if _blind_exercise():
            summary = [_hide_attribution(i) for i in summary]
        return web.json_response({"incidents": summary, "hours": hours, "gap": gap})
    except Exception as e:
        return web.json_response({"error": f"{type(e).__name__}: {e}"}, status=500)


async def incident_detail(request):
    """One incident with its member alerts (for drill-down)."""
    iid = request.query.get("id", "")
    try:
        from defensive.correlation import build_incidents
        hours = _clamp(request, "hours", 168, 1, 24 * 30)
        gap = _clamp(request, "gap", 10, 1, 240)
        for i in build_incidents(hours=hours, gap_minutes=gap):
            if i["id"] == iid:
                return web.json_response(_hide_attribution(i) if _blind_exercise() else i)
        return web.json_response({"error": f"incident {iid} not found"}, status=404)
    except Exception as e:
        return web.json_response({"error": f"{type(e).__name__}: {e}"}, status=500)


async def entity(request):
    """Everything about one entity: timeline, incidents, techniques, co-occurring entities."""
    from defensive.entities import TYPES, entity_view
    etype, value = request.query.get("type", ""), request.query.get("value", "")
    if etype not in TYPES or not value:
        return web.json_response({"error": f"type must be one of {', '.join(TYPES)}; value required"}, status=400)
    return web.json_response(entity_view(etype, value, hours=_clamp(request, "hours", 168, 1, 24 * 30),
                                         include_suppressed=request.query.get("suppressed") == "1"))


async def entity_search(request):
    from defensive.entities import search
    return web.json_response({"results": search(request.query.get("q", ""), hours=_clamp(request, "hours", 168, 1, 24 * 30))})


async def alert_entities(request):
    from defensive.entities import alert_entities as ents
    found = ents(request.query.get("id", ""))
    if found is None:
        return web.json_response({"error": "alert not found"}, status=404)
    return web.json_response({"entities": found})


# ---- cases (defensive/cases.py) ------------------------------------------------------

def _int(v, default, lo, hi):
    try:
        return max(lo, min(hi, int(v)))
    except (TypeError, ValueError):
        return default


async def _case_call(fn, *args, **kwargs):
    """Run a case operation; map its errors to HTTP and answer with the updated case."""
    from defensive import cases
    try:
        fn(*args, **kwargs)
        return web.json_response(cases.get(args[0]))
    except KeyError as e:
        return web.json_response({"error": str(e).strip("'\"")}, status=404)
    except ValueError as e:
        return web.json_response({"error": str(e)}, status=400)


async def cases_list(request):
    from defensive.cases import list_cases
    return web.json_response({"cases": list_cases(request.query.get("status") or None)})


async def case_create(request):
    from defensive.cases import create_from_incidents
    body = await json_body(request)
    ids = [str(x) for x in (body.get("incident_ids") or [])][:500]
    if not ids:
        return web.json_response({"error": "incident_ids required"}, status=400)
    try:
        case_id, created = create_from_incidents(ids, hours=_int(body.get("hours"), 168, 1, 24 * 30),
                                                 gap=_int(body.get("gap"), 10, 1, 240))
    except KeyError as e:
        return web.json_response({"error": str(e).strip("'\"")}, status=404)
    return web.json_response({"case_id": case_id, "created": created})


async def case_get(request):
    from defensive.cases import get
    try:
        return web.json_response(get(request.query.get("id", "")))
    except KeyError as e:
        return web.json_response({"error": str(e).strip("'\"")}, status=404)


async def case_update(request):
    from defensive.cases import update
    b = await json_body(request)
    fields = {k: b[k] for k in ("title", "status", "severity", "verdict", "summary") if k in b}
    return await _case_call(update, str(b.get("id", "")), **fields)


async def case_note(request):
    from defensive.cases import add_note
    b = await json_body(request)
    return await _case_call(add_note, str(b.get("id", "")), str(b.get("text", "")))


async def case_task(request):
    from defensive.cases import set_task
    b = await json_body(request)
    return await _case_call(set_task, str(b.get("id", "")), _int(b.get("task_id"), -1, -1, 10**6), bool(b.get("done")))


async def case_observable(request):
    from defensive.cases import set_observable
    b = await json_body(request)
    return await _case_call(set_observable, str(b.get("id", "")), str(b.get("type", "")), str(b.get("value", "")),
                            bool(b.get("ioc")), b.get("note"))


async def case_report(request):
    from defensive.cases import report
    case_id = request.query.get("id", "")
    try:
        md = report(case_id)
    except KeyError as e:
        return web.json_response({"error": str(e).strip("'\"")}, status=404)
    headers = {"Content-Disposition": f'attachment; filename="{case_id}.md"'} if request.query.get("download") else {}
    return web.Response(text=md, content_type="text/markdown", headers=headers)


async def navigator_layer(request):
    """Coverage as an ATT&CK Navigator layer (download)."""
    from validation.navigator import build_layer, load_report
    try:
        layer = build_layer(load_report())
    except (FileNotFoundError, json.JSONDecodeError):
        return web.json_response({"error": "No validation report yet. Run the gap analysis first."}, status=404)
    filename = f"purple-team-coverage-{layer['name'][-10:]}.json"
    return web.Response(text=json.dumps(layer, indent=2), content_type="application/json",
                        headers={"Content-Disposition": f'attachment; filename="{filename}"'})


async def preflight(request):
    return web.Response()  # headers added by cors_and_json_guard


app = web.Application(middlewares=[cors_and_json_guard])
app.router.add_route('OPTIONS', '/{tail:.*}', preflight)
app.router.add_get('/api/data', get_dashboard_data)
app.router.add_post('/api/run', trigger_run)
app.router.add_post('/api/reset', reset_data)
app.router.add_post('/api/analyze', analyze_rule)
app.router.add_post('/api/adopt', adopt_rule)
app.router.add_post('/api/unadopt', remove_rule)
app.router.add_post('/api/decision', set_decision)
app.router.add_post('/api/redraft', redraft)
app.router.add_get('/api/report', incident_report)
app.router.add_get('/api/incidents', incidents)
app.router.add_get('/api/incident', incident_detail)
app.router.add_get('/api/navigator-layer', navigator_layer)
app.router.add_get('/api/exercise/active', exercise_active)
app.router.add_get('/api/entity', entity)
app.router.add_get('/api/entities/search', entity_search)
app.router.add_get('/api/alert-entities', alert_entities)
app.router.add_get('/api/cases', cases_list)
app.router.add_post('/api/cases', case_create)
app.router.add_get('/api/case', case_get)
app.router.add_post('/api/case/update', case_update)
app.router.add_post('/api/case/note', case_note)
app.router.add_post('/api/case/task', case_task)
app.router.add_post('/api/case/observable', case_observable)
app.router.add_get('/api/case/report', case_report)

if __name__ == '__main__':
    load_or_create_token()
    print(f"API token: {token_path()} (the HUD asks for it once)")
    web.run_app(app, host=BIND_HOST, port=8082)
