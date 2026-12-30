// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-Commons-Clause
// Copyright 2026 les auteurs d'Infraligator (voir NOTICE)
//! Le nom d'une version. À l'intérieur, trois nombres : le dernier vaut
//! `100 × numéro + build`, donc l'ordre reste celui des nombres et les vieux
//! agents savent le lire. `0.10.1202` se montre « beta-0.10.12.build-02 » tant
//! qu'elle est en test, puis « 0.10.12 » une fois vérifiée, sans que les fichiers
//! changent : c'est la liste signée qui le dit, pas le programme.

/// `0.10.1202` → (« 0.10.12 », 2). `None` : version d'avant les builds.
pub fn split(v: &str) -> Option<(String, u64)> {
    let n: Vec<u64> = v.split('.').map(|x| x.parse().ok()).collect::<Option<_>>()?;
    let [a, b, c] = n[..] else { return None };
    let old = (a, b) < (0, 11) && c < 100;
    (!old && c % 100 > 0).then(|| (format!("{a}.{b}.{}", c / 100), c % 100))
}

/// Étiquette d'une version en test, et adresse de ses fichiers pour toujours.
pub fn tag(v: &str) -> String {
    split(v).map_or_else(|| format!("v{v}"), |(n, b)| format!("beta-{n}.build-{b:02}"))
}

/// Ce que l'on montre. `verified` : les versions vérifiées connues, ou `None`
/// si aucune liste n'a encore été lue.
pub fn name<S: AsRef<str>>(v: &str, verified: Option<&[S]>) -> String {
    match (split(v), verified) {
        (None, _) => v.to_owned(),
        (Some((n, _)), Some(l)) if l.iter().any(|x| x.as_ref() == v) => n,
        (Some(_), Some(_)) => tag(v),
        (Some((n, b)), None) => format!("{n}.build-{b:02}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        let none: &[&str] = &[];
        assert_eq!(name("0.10.1202", Some(none)), "beta-0.10.12.build-02");
        assert_eq!(name("0.10.1210", Some(&["0.10.1210"])), "0.10.12");
        assert_eq!(name("0.10.1202", Some(&["0.10.1210"])), "beta-0.10.12.build-02");
        assert_eq!(name::<&str>("0.10.1202", None), "0.10.12.build-02");
        assert_eq!(
            (tag("0.11.1"), tag("0.11.110"), tag("1.0.12")),
            ("beta-0.11.0.build-01".into(), "beta-0.11.1.build-10".into(), "beta-1.0.0.build-12".into())
        );
        // Les versions d'avant gardent leur nom.
        for v in ["0.10.10", "0.6.1", "0.10.99", "x", "", "1.2", "1.2.3.4"] {
            assert_eq!((name(v, Some(none)), split(v)), (v.to_owned(), None));
        }
        assert_eq!(tag("0.10.10"), "v0.10.10");
    }
}
