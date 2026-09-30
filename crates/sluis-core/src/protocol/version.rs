//! Protocol versioning between the layers (spec 002, Req 18; E3-S2): a
//! downstream and a server of adjacent versions keep working together, and
//! a pair further apart refuses with a body that names both versions and
//! what to upgrade.
//!
//! [`negotiate`] is a total function over the two versions, so every pair
//! has an answer.

/// The outcome of comparing this layer's protocol version with the one on the
/// other end.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Negotiation {
    /// They work together, speaking `0`: the older of the two versions.
    Compatible(u32),
    /// More than one version apart; `older` is the side to upgrade.
    Incompatible { older: Side },
}

/// One end of a connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Side {
    /// This layer.
    Ours,
    /// The layer on the other end.
    Theirs,
}

/// Compare this layer's version with the other end's. Adjacent versions
/// (one apart) and equal ones are compatible and speak the older; anything
/// further apart is not, and the older side is the one to upgrade.
#[mvl::total]
pub fn negotiate(ours: u32, theirs: u32) -> Negotiation {
    if ours.abs_diff(theirs) <= 1 {
        Negotiation::Compatible(ours.min(theirs))
    } else if ours < theirs {
        Negotiation::Incompatible { older: Side::Ours }
    } else {
        Negotiation::Incompatible {
            older: Side::Theirs,
        }
    }
}

/// The refusal text for a version pair that doesn't negotiate, naming both
/// versions and what to upgrade. `ours` is the receiving layer (a server
/// layer), `theirs` the sender (a proxy, or the layer in front of it).
#[mvl::total]
pub fn upgrade_message(ours: u32, theirs: u32, older: Side) -> String {
    let (who, what) = match older {
        Side::Ours => ("this server", "the server"),
        Side::Theirs => ("the proxy", "the proxy"),
    };
    format!(
        "sluis: protocol version mismatch: this server speaks Sluis-Protocol: {ours}, the request says {theirs}; layers may be at most one version apart, and {who} is the older: upgrade {what}\n"
    )
}
