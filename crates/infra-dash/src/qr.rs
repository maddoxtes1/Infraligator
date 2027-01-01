// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-Commons-Clause
// Copyright 2026 les auteurs d'Infraligator (voir NOTICE)
//! QR code minimal (ISO 18004) : octets, correction L, versions 1 à 9 et 11,
//! masque fixe. Juste de quoi montrer une clé de codes à 6 chiffres ou un réglage
//! de VPN à un téléphone, sans l'envoyer à un service extérieur.

/// (version, octets de données, octets de correction par bloc, nombre de blocs).
/// La 10 manque : ses blocs n'ont pas tous la même taille.
const VERSIONS: [(usize, usize, usize, usize); 10] = [
    (1, 19, 7, 1),
    (2, 34, 10, 1),
    (3, 55, 15, 1),
    (4, 80, 20, 1),
    (5, 108, 26, 1),
    (6, 136, 18, 2),
    (7, 156, 20, 2),
    (8, 194, 24, 2),
    (9, 232, 30, 2),
    (11, 324, 20, 4),
];

fn mul(a: u8, b: u8) -> u8 {
    let mut z = 0u8;
    for i in (0..8).rev() {
        z = (z << 1) ^ ((z >> 7) * 0x1d);
        z ^= ((b >> i) & 1) * a;
    }
    z
}

fn correction(data: &[u8], n: usize) -> Vec<u8> {
    let mut g = vec![0u8; n];
    g[n - 1] = 1;
    let mut root = 1;
    for _ in 0..n {
        for j in 0..n {
            g[j] = mul(g[j], root) ^ g.get(j + 1).copied().unwrap_or(0);
        }
        root = mul(root, 2);
    }
    let mut r = vec![0u8; n];
    for b in data {
        let f = b ^ r.remove(0);
        r.push(0);
        r.iter_mut().zip(&g).for_each(|(x, y)| *x ^= mul(*y, f));
    }
    r
}

struct Grid {
    n: usize,
    dark: Vec<bool>,
    fixed: Vec<bool>,
}

impl Grid {
    fn set(&mut self, x: usize, y: usize, on: bool) {
        self.dark[y * self.n + x] = on;
        self.fixed[y * self.n + x] = true;
    }

    /// Carrés concentriques : repères de coin (rayon 4) et d'alignement (2).
    fn target(&mut self, cx: usize, cy: usize, r: usize) {
        for y in cy.saturating_sub(r)..=(cy + r).min(self.n - 1) {
            for x in cx.saturating_sub(r)..=(cx + r).min(self.n - 1) {
                let d = x.abs_diff(cx).max(y.abs_diff(cy));
                self.set(x, y, if r == 4 { d != 2 && d != 4 } else { d != 1 });
            }
        }
    }
}

/// Lignes du dessin (vrai = noir), sans la marge. `None` si c'est trop long.
pub fn encode(text: &str) -> Option<Vec<Vec<bool>>> {
    let raw = text.as_bytes();
    // La longueur tient sur 8 bits jusqu'à la version 9, sur 16 ensuite.
    let &(v, size, ec, blocks) = VERSIONS.iter().find(|x| raw.len() + if x.0 < 10 { 2 } else { 3 } <= x.1)?;
    let len = u16::try_from(raw.len()).ok()?.to_be_bytes();
    // Mode octets (4 bits), longueur, données, fin, remplissage.
    let mut data = vec![0x40];
    for b in len[usize::from(v < 10)..].iter().chain(raw) {
        *data.last_mut()? |= b >> 4;
        data.push(b << 4);
    }
    data.extend([0xec, 0x11].iter().cycle().take(size - data.len()));
    let parts: Vec<&[u8]> = data.chunks(size / blocks).collect();
    let ecs: Vec<Vec<u8>> = parts.iter().map(|p| correction(p, ec)).collect();
    let mut all = Vec::new();
    for i in 0..size / blocks {
        all.extend(parts.iter().map(|p| p[i]));
    }
    for i in 0..ec {
        all.extend(ecs.iter().map(|p| p[i]));
    }

    let n = 17 + 4 * v;
    let mut g = Grid { n, dark: vec![false; n * n], fixed: vec![false; n * n] };
    for i in 0..n {
        g.set(6, i, i % 2 == 0);
        g.set(i, 6, i % 2 == 0);
    }
    for (x, y) in [(3, 3), (n - 4, 3), (3, n - 4)] {
        g.target(x, y, 4);
    }
    if v > 1 {
        let far = n - 7;
        let at: &[usize] = if v < 7 { &[6, far] } else { &[6, (6 + far) / 2, far] };
        for &x in at {
            for &y in at {
                if ![(6, 6), (6, far), (far, 6)].contains(&(x, y)) {
                    g.target(x, y, 2);
                }
            }
        }
    }
    // Format : correction L, masque 0.
    let mut rem = 1u32 << 3;
    for _ in 0..10 {
        rem = (rem << 1) ^ ((rem >> 9) * 0x537);
    }
    let f = ((1 << 13) | rem) ^ 0x5412;
    let bit = |i: usize| f >> i & 1 == 1;
    for i in 0..15 {
        let (x, y) = match i {
            0..=5 => (8, i),
            6 => (8, 7),
            7 => (8, 8),
            8 => (7, 8),
            _ => (14 - i, 8),
        };
        g.set(x, y, bit(i));
        if i < 8 { g.set(n - 1 - i, 8, bit(i)) } else { g.set(8, n - 15 + i, bit(i)) }
    }
    g.set(8, n - 8, true);
    if v >= 7 {
        let mut rem = v;
        for _ in 0..12 {
            rem = (rem << 1) ^ ((rem >> 11) * 0x1f25);
        }
        let b = v << 12 | rem;
        for i in 0..18 {
            let (p, q) = (n - 11 + i % 3, i / 3);
            g.set(p, q, b >> i & 1 == 1);
            g.set(q, p, b >> i & 1 == 1);
        }
    }
    // Données en zigzag, deux colonnes à la fois, de bas en haut puis de haut en bas.
    let mut i = 0;
    let mut up = true;
    let cols = (0..n).rev().filter(|x| *x != 6).collect::<Vec<_>>();
    for pair in cols.chunks(2) {
        for k in 0..n {
            let y = if up { n - 1 - k } else { k };
            for &x in pair {
                if !g.fixed[y * n + x] {
                    let on = all.get(i / 8).is_some_and(|b| b >> (7 - i % 8) & 1 == 1);
                    g.dark[y * n + x] = on ^ ((x + y) % 2 == 0);
                    i += 1;
                }
            }
        }
        up = !up;
    }
    Some(g.dark.chunks(n).map(<[bool]>::to_vec).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_answers() {
        // Exemple connu de correction (« HELLO WORLD », version 1-M).
        let d = [32, 91, 11, 120, 209, 114, 220, 77, 67, 64, 236, 17, 236, 17, 236, 17];
        assert_eq!(correction(&d, 10), [196, 35, 39, 119, 235, 215, 231, 226, 93, 23]);
        assert_eq!(encode("a").unwrap().len(), 21);
        assert_eq!(encode(&"a".repeat(230)).unwrap().len(), 53);
        assert_eq!(encode(&"a".repeat(231)).unwrap().len(), 61);
        assert!(encode(&"a".repeat(322)).is_none());
    }

    /// Dessins relus par un vrai lecteur.
    #[test]
    #[ignore = "affiche un dessin pour un lecteur extérieur"]
    fn print() {
        for n in [5, 30, 50, 70, 100, 130, 150, 190, 230, 231, 290, 321] {
            let s: String = ('!'..='z').cycle().take(n).collect();
            println!("QR {s}");
            for l in encode(&s).unwrap() {
                println!("{}", l.iter().map(|b| if *b { '#' } else { '.' }).collect::<String>());
            }
        }
    }
}
