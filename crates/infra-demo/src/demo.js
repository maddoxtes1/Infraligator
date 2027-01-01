// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-Commons-Clause
// Aperçu seulement, servi par infra-demo : un faux terminal et un bandeau.
// Faux terminal : quelques commandes, réponses inventées.
const replies = {
  help: 'Commandes simulées : ls, docker ps, uptime, whoami, uname, df, clear, exit',
  ls: 'compose.yml  data  sauvegardes',
  'docker ps': 'NAMES       IMAGE                      STATUS\r\njellyfin    jellyfin/jellyfin:latest   Up 7 days (healthy)\r\nphotos      ghcr.io/example/photos:2   Up 7 days (healthy)',
  uptime: ' 14:02:11 up 23 days,  3:40,  1 user,  load average: 0.61, 0.56, 0.53',
  whoami: 'admin', uname: 'Linux', 'uname -a': 'Linux media 6.12.57+deb13-amd64 x86_64 GNU/Linux',
  df: '/dev/sda1   64G   31G   33G  49% /', clear: '\x1b[2J\x1b[H',
};
window.WebSocket = class {
  constructor(url) {
    this.at = url.endsWith('/docker') ? 'root@conteneur:/# ' : url.endsWith('/unraid') ? 'root@Tower:~# ' : 'admin@apercu:~$ '; this.readyState = 0; this.line = '';
    setTimeout(() => { this.readyState = 1; this.onmessage({ data: 'ready' }); this.print('Terminal simulé : tape « help ».\r\n' + this.prompt()); }, 400);
  }
  close() { if (this.readyState < 3) { this.readyState = 3; this.onclose?.({ code: 1000, reason: '' }); } }
  prompt() { return this.at; }
  print(s) { this.onmessage({ data: new TextEncoder().encode(s) }); }
  send(d) {
    if (typeof d === 'string') return; // taille de la fenêtre
    for (const c of new TextDecoder().decode(d)) {
      if (c === '\r') {
        const cmd = this.line.trim(); this.line = '';
        this.print('\r\n');
        if (cmd === 'exit') { this.readyState = 3; this.onclose?.({ code: 1000, reason: '' }); return; }
        const r = Object.hasOwn(replies, cmd) ? replies[cmd] : cmd && `${cmd} : non simulé dans l'aperçu`;
        this.print((r ? (cmd === 'clear' ? r : `${r}\r\n`) : '') + this.prompt());
      } else if (c === '\x7f') {
        if (this.line) { this.line = this.line.slice(0, -1); this.print('\b \b'); }
      } else if (c >= ' ') { this.line += c; this.print(c); }
    }
  }
};
document.addEventListener('DOMContentLoaded', () => {
  const b = document.createElement('div');
  b.className = 'demo';
  b.textContent = 'Aperçu : tout est simulé, aucune machine connectée';
  document.documentElement.append(b);
  // Le vrai dashboard écrit ce code dans ses journaux.
  fetch('/api/state').then((r) => r.json()).then((s) => { if (s.setup) b.textContent = `Aperçu : le code d'installation est ${s.code}`; });
});
