// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-Commons-Clause
// Copyright 2026 les auteurs d'Infraligator (voir NOTICE)
//! Le nom d'une version. À l'intérieur, trois nombres : le dernier vaut
//! `100 × numéro + build`, donc l'ordre reste celui des nombres et les vieux
//! agents savent le lire. `0.10.1202` se montre « beta-0.10.12.build-02 » tant
//! qu'elle est en test, puis « beta-0.10.12 » une fois vérifiée, sans que les
//! fichiers changent : c'est la liste signée qui le dit, pas le programme.
//! « beta » reste dans tous les noms jusqu'à la 1.0.0, puis seulement en test.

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

/// L'inverse de `tag`, pour une version en test seulement.
pub fn from_tag(t: &str) -> Option<String> {
    let (n, b) = t.strip_prefix("beta-")?.split_once(".build-")?;
    let (head, patch) = n.rsplit_once('.')?;
    let v = format!("{head}.{}", patch.parse::<u64>().ok()?.checked_mul(100)?.checked_add(b.parse().ok()?)?);
    (tag(&v) == t).then_some(v)
}

/// Deux builds du même numéro dans une liste (de la plus récente à la plus
/// ancienne) ? L'ancien passerait pour vérifié, alors qu'il a été remplacé.
pub fn twice<'a>(l: impl Iterator<Item = &'a str>) -> bool {
    let n: Vec<_> = l.filter_map(split).map(|x| x.0).collect();
    n.iter().enumerate().any(|(i, x)| n[..i].contains(x))
}

/// Ce que l'on montre. `verified` : les versions vérifiées connues, ou `None`
/// si aucune liste n'a encore été lue.
pub fn name<S: AsRef<str>>(v: &str, verified: Option<&[S]>) -> String {
    let beta = if v.starts_with("0.") { "beta-" } else { "" };
    match (split(v), verified) {
        (None, _) => v.to_owned(),
        (Some((n, _)), Some(l)) if l.iter().any(|x| x.as_ref() == v) => format!("{beta}{n}"),
        (Some(_), Some(_)) => tag(v),
        (Some((n, b)), None) => format!("{beta}{n}.build-{b:02}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        let none: &[&str] = &[];
        assert_eq!(name("0.10.1202", Some(none)), "beta-0.10.12.build-02");
        assert_eq!(name("0.10.1210", Some(&["0.10.1210"])), "beta-0.10.12");
        assert_eq!((name("1.0.3", Some(&["1.0.3"])), name("1.0.3", Some(none))), ("1.0.0".into(), "beta-1.0.0.build-03".into()));
        assert_eq!((name::<&str>("1.0.3", None), name("0.11.105", Some(&["0.11.105"]))), ("1.0.0.build-03".into(), "beta-0.11.1".into()));
        assert_eq!(name("0.10.1202", Some(&["0.10.1210"])), "beta-0.10.12.build-02");
        assert_eq!(name::<&str>("0.10.1202", None), "beta-0.10.12.build-02");
        assert_eq!(
            (tag("0.11.1"), tag("0.11.110"), tag("1.0.12")),
            ("beta-0.11.0.build-01".into(), "beta-0.11.1.build-10".into(), "beta-1.0.0.build-12".into())
        );
        // Les versions d'avant gardent leur nom.
        for v in ["0.10.10", "0.6.1", "0.10.99", "x", "", "1.2", "1.2.3.4"] {
            assert_eq!((name(v, Some(none)), split(v)), (v.to_owned(), None));
        }
        assert_eq!(tag("0.10.10"), "v0.10.10");
        assert_eq!(from_tag("beta-0.10.12.build-02").as_deref(), Some("0.10.1202"));
        for bad in [
            "0.10.12",
            "beta-0.10.12",
            "beta-0.10.12.build-2",
            "beta-0.10.12.build-00",
            "beta-0.10.12.build-102",
            "beta-0.10.99999999999999999999.build-01",
            "v0.10.9",
            "",
        ] {
            assert_eq!(from_tag(bad), None, "{bad}");
        }
        assert!(twice(["0.10.1202", "0.10.1201", "0.10.9"].into_iter()));
        assert!(!twice(["0.10.1202", "0.10.1101", "0.10.10", "0.10.9"].into_iter()));
    }
}
