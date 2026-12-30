// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-Commons-Clause
// Copyright 2026 les auteurs d'Infraligator (voir NOTICE)
//! Code commun à l'agent et au dashboard. Que du collage : la crypto vient de
//! `ring`, le TLS de `rustls`, le HTTP de `hyper`.
#![forbid(unsafe_code)]

pub mod audit;
pub mod crypt;
pub mod enroll;
pub mod http;
pub mod minisign;
pub mod release;
pub mod tls;
pub mod util;
pub mod x509;

pub use hyper;
pub use rustls;
pub use tokio_rustls;
