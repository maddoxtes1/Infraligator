// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-Commons-Clause
// Copyright 2026 les auteurs d'Infraligator (voir NOTICE)
//! Lancement de programmes : tableau d'arguments, environnement vidé, délai,
//! sortie bornée. Aucun shell, nulle part.
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::process::Command;

pub const MAX_OUTPUT: usize = 1 << 20;
pub const PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

pub struct Output {
    pub ok: bool,
    #[cfg_attr(not(test), allow(dead_code))]
    pub timed_out: bool,
    pub stdout: String,
    /// Sortie d'erreur ; pour docker compose c'est là que va la progression.
    pub stderr: String,
}

impl Output {
    fn failed(msg: String) -> Self {
        Self { ok: false, timed_out: false, stdout: String::new(), stderr: msg }
    }
    pub fn text(&self) -> String {
        format!("{}{}", self.stdout, self.stderr)
    }
}

async fn capture(mut r: impl AsyncRead + Unpin) -> String {
    let mut out = Vec::new();
    let mut buf = [0u8; 8192];
    let mut cut = false;
    // On continue de lire après la limite pour ne pas bloquer le programme.
    while let Ok(n) = r.read(&mut buf).await {
        if n == 0 {
            break;
        }
        let room = MAX_OUTPUT.saturating_sub(out.len());
        out.extend_from_slice(&buf[..n.min(room)]);
        cut |= n > room;
    }
    let mut s = String::from_utf8_lossy(&out).into_owned();
    if cut {
        s.push_str("\n[sortie tronquée]\n");
    }
    s
}

pub fn command(program: &str, args: &[&str]) -> Command {
    let mut c = Command::new(program);
    c.args(args)
        .env_clear()
        .env("PATH", PATH)
        .env("LC_ALL", "C")
        .env("DEBIAN_FRONTEND", "noninteractive")
        .env("HOME", "/root")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    // Compose : pas de fichiers distants (git, OCI) tirés pendant une lecture.
    c.env("COMPOSE_EXPERIMENTAL_GIT_REMOTE", "false").env("COMPOSE_EXPERIMENTAL_OCI_REMOTE", "false").env("COMPOSE_PROGRESS", "plain");
    c
}

pub async fn run(program: &str, args: &[&str], secs: u64) -> Output {
    run_cmd(command(program, args), program, secs).await
}

pub async fn run_in(dir: &Path, program: &str, args: &[&str], secs: u64) -> Output {
    let mut c = command(program, args);
    c.current_dir(dir);
    run_cmd(c, program, secs).await
}

pub async fn run_cmd(mut c: Command, program: &str, secs: u64) -> Output {
    let mut child = match c.spawn() {
        Ok(c) => c,
        Err(e) => return Output::failed(format!("{program} : {e}")),
    };
    let (Some(o), Some(e)) = (child.stdout.take(), child.stderr.take()) else { return Output::failed("tuyaux absents".into()) };
    let all = async { tokio::join!(capture(o), capture(e), child.wait()) };
    match tokio::time::timeout(Duration::from_secs(secs), all).await {
        Ok((stdout, stderr, st)) => Output { ok: st.is_ok_and(|s| s.success()), timed_out: false, stdout, stderr },
        Err(_) => Output { timed_out: true, ..Output::failed(format!("{program} : délai de {secs} s dépassé")) },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn no_shell_and_limits() {
        let o = run("echo", &["$(id)", ";", "`x`"], 5).await;
        assert_eq!(o.stdout, "$(id) ; `x`\n");
        let o = run("sleep", &["5"], 1).await;
        assert!(o.timed_out && !o.ok);
        let o = run("head", &["-c", "3000000", "/dev/zero"], 10).await;
        assert!(o.ok && o.stdout.len() < MAX_OUTPUT + 100);
        assert!(!run("n-existe-pas", &[], 1).await.ok);
    }
}
