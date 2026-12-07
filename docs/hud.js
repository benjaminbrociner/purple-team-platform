// Shared by every HUD page: sends the per-install API token to the platform's local services.
//
// The offensive (:8081) and validation (:8082) APIs and the defensive WebSocket (:8765) refuse
// requests without the token (common/auth.py). The token lives in a 0600 file outside the
// repository; the HUD asks for it once and keeps it in this browser's localStorage, which other
// local accounts and other sites can't read.
(function () {
    'use strict';
    const KEY = 'ptpApiToken';
    const TOKEN_FILE = '~/.config/purple-team-platform/api_token';
    const API_ORIGINS = ['http://127.0.0.1:8081', 'http://127.0.0.1:8082', 'http://localhost:8081', 'http://localhost:8082'];

    const getToken = () => { try { return localStorage.getItem(KEY) || ''; } catch { return ''; } };
    const setToken = (t) => { try { localStorage.setItem(KEY, t); } catch { /* storage blocked */ } };
    const isApi = (url) => API_ORIGINS.some(o => String(url).startsWith(o + '/'));

    // ---- token banner ----------------------------------------------------------------------
    function showTokenBanner(reason) {
        if (document.getElementById('ptp-token-banner')) return;
        const draw = () => {
            const bar = document.createElement('div');
            bar.id = 'ptp-token-banner';
            bar.setAttribute('role', 'alert');
            bar.style.cssText = 'position:fixed;top:0;left:0;right:0;z-index:9999;background:#fffbeb;border-bottom:1px solid #fcd34d;' +
                'color:#78350f;font:13px system-ui,sans-serif;padding:8px 12px;display:flex;gap:8px;align-items:center;flex-wrap:wrap';
            const text = document.createElement('span');
            text.textContent = `${reason} Paste the platform API token (run: cat ${TOKEN_FILE}):`;
            const input = document.createElement('input');
            input.type = 'password';
            input.autocomplete = 'off';
            input.style.cssText = 'flex:1;min-width:12rem;border:1px solid #d6d3d1;border-radius:4px;padding:3px 6px;font:inherit';
            const save = document.createElement('button');
            save.textContent = 'Save';
            save.style.cssText = 'background:#b45309;color:#fff;border:0;border-radius:4px;padding:4px 10px;font-weight:600;cursor:pointer';
            const apply = () => { if (input.value.trim()) { setToken(input.value.trim()); location.reload(); } };
            save.addEventListener('click', apply);
            input.addEventListener('keydown', e => { if (e.key === 'Enter') apply(); });
            bar.append(text, input, save);
            document.body.prepend(bar);
        };
        if (document.body) draw(); else document.addEventListener('DOMContentLoaded', draw);
    }

    // ---- fetch: add the token to API requests ------------------------------------------------
    const nativeFetch = window.fetch.bind(window);
    window.fetch = async function (input, init) {
        const url = typeof input === 'string' ? input : (input && input.url) || '';
        if (!isApi(url)) return nativeFetch(input, init);
        const opts = Object.assign({}, init || {});
        const headers = new Headers(opts.headers || (typeof input === 'object' && input.headers) || {});
        headers.set('Authorization', 'Bearer ' + getToken());
        opts.headers = headers;
        const response = await nativeFetch(input, opts);
        if (response.status === 401) showTokenBanner(getToken() ? 'The saved API token was rejected.' : 'API token needed.');
        return response;
    };

    // ---- WebSocket URL with the token (browsers can't set headers on a WebSocket) ------------
    window.ptpWsUrl = (base) => `${base.replace(/\/$/, '')}/?token=${encodeURIComponent(getToken())}`;

    // ---- links to the APIs (reports, Navigator layer): fetch with the token ------------------
    document.addEventListener('click', async (e) => {
        const a = e.target.closest && e.target.closest('a[href]');
        if (!a || !isApi(a.href) || e.defaultPrevented) return;
        e.preventDefault();
        const newTab = a.target === '_blank' ? window.open('', '_blank') : null;
        try {
            const r = await window.fetch(a.href);
            if (!r.ok) throw new Error(`HTTP ${r.status}`);
            const disposition = r.headers.get('Content-Disposition') || '';
            const name = (disposition.match(/filename="([^"]+)"/) || [])[1];
            if (name) {
                const url = URL.createObjectURL(await r.blob());
                const dl = Object.assign(document.createElement('a'), { href: url, download: name });
                document.body.append(dl); dl.click(); dl.remove();
                setTimeout(() => URL.revokeObjectURL(url), 10000);
                if (newTab) newTab.close();
            } else {
                const url = URL.createObjectURL(new Blob([await r.text()], { type: 'text/plain;charset=utf-8' }));
                if (newTab) newTab.location = url; else location.href = url;
            }
        } catch (err) {
            if (newTab) newTab.close();
            alert(`Could not load ${a.textContent.trim() || 'the link'}: ${err.message}`);
        }
    }, true);

    if (!getToken()) showTokenBanner('API token needed.');
})();
