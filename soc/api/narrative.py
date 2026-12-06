"""Plain-English wording for the web UI: one-sentence incident headlines, readable ML reasons and
feature labels. Purely deterministic templates over data the pipeline already produced – no LLM,
nothing is invented."""

# ML feature / reason code → what it means for an analyst
FEATURE_TEXT = {
    # LANL – authentication behaviour
    "n_events": "sign-in events",
    "n_dst_comp": "hosts signed in to",
    "n_src_comp": "hosts signed in from",
    "n_dst_user": "different target accounts used",
    "n_new_dst_comp": "hosts signed in to for the first time",
    "new_dst_ratio": "share of target hosts that are new",
    "n_new_src_comp": "hosts signed in from for the first time",
    "n_new_src_events": "sign-ins from hosts new to this account",
    "new_src_ntlm_events": "NTLM sign-ins from hosts new to this account",
    "new_src_max_fanin": "accounts sharing a newly used source host",
    "src_max_fanin": "accounts sharing a source host",
    "n_new_edge": "network paths nobody used before",
    "n_new_edge_src_new": "never-seen paths from a new source host",
    "fail_ratio": "share of failed sign-ins",
    "ntlm_ratio": "share of NTLM sign-ins",
    "remote_ratio": "share of remote sign-ins",
    "unusual_hour_ratio": "activity at unusual hours",
    "max_per_minute": "peak sign-ins per minute",
    "rare_src_max": "rarest source host for this account",
    "rare_dst_max": "rarest destination host for this account",
    "rare_edge_max": "rarest source → destination path",
    "rare_combo_max": "rarest account + host combination",
}


def reason_text(code: str) -> str:
    """'new_src_ntlm_events' → 'unusual NTLM sign-ins from a new source host'."""
    return f"unusual {FEATURE_TEXT.get(code, code.replace('_', ' '))}"


def label(code: str) -> str:
    return FEATURE_TEXT.get(code, code.replace("_", " "))


def hits(inc: dict) -> int:
    """Số lần phát hiện thật (cảnh báo luật lặp lại đã gộp ×N được cộng lại)."""
    return inc.get("n_hits") or inc["n_alerts"]


def headline(inc: dict) -> str:
    """One sentence that says what happened, built from the attack chain."""
    c = inc.get("attack_chain") or {}
    ent = inc["entity"].removeprefix("host:")
    acc, tgt = len(c.get("compromised_accounts", [])), len(c.get("touched_hosts", []))
    ntlm = [e for e in c.get("timeline", []) if e.get("auth") == "NTLM"]
    how = " mostly over NTLM, a typical Pass-the-Hash sign" if c.get("timeline") and \
        len(ntlm) * 2 >= len(c["timeline"]) else ""
    if inc["entity_type"] == "host":
        if acc >= 3:
            return (f"Host {ent} looks like an attacker's jump host: {acc} accounts signed in "
                    f"from it for the first time and reached {tgt} other hosts{how}.")
        return f"Host {ent} was used by {acc} account(s) that had never used it before."
    main = c.get("main_host")
    if main and acc >= 3:
        return (f"Account {ent} signed in from unfamiliar hosts; the trail leads to {main}, "
                f"a likely jump host used by {acc} accounts to reach {tgt} hosts{how}.")
    return (f"Account {ent} behaved unlike its usual self "
            f"({hits(inc)} detections from rules and machine learning).")


def fmt_minutes(m) -> str:
    """12.5 → '13 min', 190 → '3.2 h', None → '—'."""
    if m is None:
        return "—"
    if m < 60:
        return f"{m:.0f} min"
    if m < 48 * 60:
        return f"{m / 60:.1f} h"
    return f"{m / 1440:.1f} days"
