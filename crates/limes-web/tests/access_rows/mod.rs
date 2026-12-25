//! Matrix rows for the routes added by each area; the older rows are in `access.rs`. These run before those, so a
//! row here must not remove anything the others use.

mod findings;
mod inventory;
mod operations;
mod shell;

use super::{Fixture, Spec};

pub(super) fn rows(fixture: &Fixture) -> Vec<Spec> {
    [
        shell::rows(fixture),
        inventory::rows(fixture),
        findings::rows(fixture),
        operations::rows(fixture),
    ]
    .into_iter()
    .flatten()
    .collect()
}
