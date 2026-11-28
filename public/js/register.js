'use strict';
(async () => {
  const $ = (id) => document.getElementById(id);
  const s = await BSA.api('/api/session').catch(() => ({}));
  if (s.authenticated) { location.replace('/app'); return; }
  const invite = new URLSearchParams(location.hash.slice(1)).get('invite');
  if (invite) {
    $('org-field').classList.add('hidden');
    $('reg-title').textContent = 'Join your team';
    $('reg-sub').textContent = 'You have been invited to an organisation on BuildSmith Alert.';
  } else if (s.registrationOpen === false) {
    BSA.show($('reg-msg'), 'Sign-up is by invitation only. Ask your organisation owner for an invite link.');
  }

  const bar = $('strength-bar'), txt = $('strength-text');
  $('password').addEventListener('input', () => {
    const v = $('password').value;
    let score = 0;
    if (v.length >= 12) score++;
    if (v.length >= 16) score++;
    if (/[a-z]/.test(v) && /[A-Z]/.test(v)) score++;
    if (/\d/.test(v)) score++;
    if (/[^A-Za-z0-9]/.test(v)) score++;
    const pct = Math.min(100, score * 20);
    bar.style.width = pct + '%';
    bar.style.background = pct < 40 ? 'var(--danger)' : pct < 80 ? 'var(--warn)' : 'var(--ok)';
    txt.textContent = v.length < 12 ? `${12 - v.length} more characters needed` : pct < 80 ? 'Good. Longer is stronger.' : 'Strong password';
  });

  $('register-form').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    BSA.hide($('reg-msg'));
    try {
      await BSA.api('/api/auth/register', { method: 'POST', body: {
        orgName: $('orgName').value, name: $('name').value, email: $('email').value, password: $('password').value,
        acceptTerms: $('accept').checked, invite: invite || undefined,
      } });
      location.replace('/app');
    } catch (e) { BSA.show($('reg-msg'), e.message); }
  });
})();
