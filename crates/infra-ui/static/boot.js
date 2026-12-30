// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-Commons-Clause
// Copyright 2026 les auteurs d'Infraligator (voir NOTICE)
import init from '/app/infra_ui.js';
// Le thème gardé, dès le premier affichage : pas d'éclair blanc la nuit.
try { const l = JSON.parse(localStorage.getItem('look')); if (/^[a-z]+$/.test(l.theme) && l.theme !== 'auto') document.documentElement.dataset.th = l.theme; } catch { /* premier passage */ }
init({ module_or_path: '/app/infra_ui_bg.wasm' });
// Refusé avec un certificat maison : seules les notifications manquent alors.
if ('serviceWorker' in navigator) navigator.serviceWorker.register('/sw.js').catch(() => {});
