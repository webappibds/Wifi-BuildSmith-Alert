'use strict';
(async () => {
  const $ = (id) => document.getElementById(id);
  const s = await BSA.api('/api/session').catch(() => ({}));
  if (s.authenticated) { location.replace('/app'); return; }
  if (s.mfaRequired) { BSA.csrf = s.csrf; $('login-form').classList.add('hidden'); $('mfa-form').classList.remove('hidden'); }
  if (s.demo) {
    $('demo-box').classList.remove('hidden');
    $('demo-btn').addEventListener('click', () => { $('email').value = s.demo.email; $('password').value = s.demo.password; $('login-form').requestSubmit(); });
    if (location.hash === '#demo') $('demo-box').classList.add('success-box');
  }

  $('login-form').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    BSA.hide($('login-msg'));
    $('login-btn').disabled = true;
    try {
      const r = await BSA.api('/api/auth/login', { method: 'POST', body: { email: $('email').value, password: $('password').value } });
      if (r.mfaRequired) {
        const s2 = await BSA.api('/api/session');
        BSA.csrf = s2.csrf;
        $('login-form').classList.add('hidden'); $('mfa-form').classList.remove('hidden'); $('code').focus();
      } else location.replace('/app');
    } catch (e) { BSA.show($('login-msg'), e.message); }
    finally { $('login-btn').disabled = false; }
  });

  $('mfa-form').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    BSA.hide($('mfa-msg'));
    try { await BSA.api('/api/auth/mfa', { method: 'POST', body: { code: $('code').value.trim() } }); location.replace('/app'); }
    catch (e) { BSA.show($('mfa-msg'), e.status === 401 && /sign in/i.test(e.message) ? 'Your sign-in expired. Reload and start again.' : e.message); }
  });
})();
