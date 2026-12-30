<?php
// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-Commons-Clause
// Boutons de la page du plugin. Unraid a déjà vérifié la session et le jeton
// csrf_token de chaque POST (local_prepend.php). Rien d'autre que cette liste.
header('Content-Type: application/json');
header('X-Content-Type-Options: nosniff');
$do = $_POST['do'] ?? '';
$code = strtoupper(trim($_POST['code'] ?? ''));
$ops = [
    'status' => ['status'], 'start' => ['start'], 'stop' => ['stop'], 'log' => ['log'], 'cancel' => ['cancel'],
    'actions-on' => ['actions', 'on'], 'actions-off' => ['actions', 'off'],
    'terminal-on' => ['terminal', 'on'], 'terminal-off' => ['terminal', 'off'],
    'join' => ['join', $code], 'rejoin' => ['join', $code, '--force'],
];
if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST' || !is_string($do) || !isset($ops[$do])) {
    http_response_code(400);
    exit(json_encode(['ok' => false, 'text' => 'bad request']));
}
if (in_array($do, ['join', 'rejoin'], true) && !preg_match('/\A[0-9A-Z]{4}(-?[0-9A-Z]{4}){3}\z/', $code)) {
    exit(json_encode(['ok' => false, 'text' => 'Code : ABCD-EFGH-JKMN-PQRS']));
}
$out = [];
$rc = 1;
exec(implode(' ', array_map('escapeshellarg', array_merge(['/usr/local/bin/infra-agent', 'plugin'], $ops[$do]))) . ' 2>&1', $out, $rc);
$text = implode("\n", $out);
echo json_encode(['ok' => $rc === 0, 'text' => $text, 'status' => $do === 'status' ? json_decode($text) : null], JSON_INVALID_UTF8_SUBSTITUTE);
