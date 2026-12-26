"""Turn a parsed handshake into a posture verdict.

Two independent axes, because they have different threat models:

  * key agreement  -> confidentiality.  Vulnerable to harvest-now-decrypt-later
                      *retroactively*, so a classical verdict here is a
                      liability the day the traffic is recorded.
  * authentication -> integrity.  Only breakable by an attacker holding a CRQC
                      *at handshake time*, so it is the second migration wave.

Verdicts name which side of the connection is the blocker, because that is
what an inventory has to drive: "server X is holding back N clients" is
actionable, "connection is classical" is not.
"""

from dataclasses import dataclass, field

from .registry import (AuthClass, KexClass, group_class, group_name,
                       is_pq_group, sigscheme_class, sigscheme_name,
                       cipher_name, cipher_strength, ssh_kex_class)

# Verdicts, worst first.
PQ_OK = "pq_ok"                       # PQ key agreement negotiated
PQ_DOWNGRADED = "pq_downgraded"       # client offered PQ, server chose classical
SERVER_ONLY_PQ = "server_pq_client_not"   # server can do PQ, this client cannot
NO_PQ = "no_pq"                       # neither side offered PQ
LEGACY_PROTOCOL = "legacy_protocol"   # TLS <= 1.2: PQ not reachable at all
RESUMED = "resumed_no_fresh_kex"      # PSK-only resumption, no fresh agreement
UNKNOWN = "unknown"

SEVERITY = {
    PQ_OK: 0,
    SERVER_ONLY_PQ: 1,
    RESUMED: 2,
    PQ_DOWNGRADED: 3,
    NO_PQ: 4,
    LEGACY_PROTOCOL: 5,
    UNKNOWN: 1,
}


@dataclass
class Finding:
    proto: str = "tls"
    src: str = ""
    dst: str = ""
    sni: str | None = None
    alpn: list = field(default_factory=list)
    tls_version: str = ""
    cipher: str = ""
    sym_bits: int | None = None
    client_groups: list = field(default_factory=list)
    client_pq_groups: list = field(default_factory=list)
    client_key_shares: list = field(default_factory=list)
    selected_group: str | None = None
    kex_class: str = KexClass.UNKNOWN.value
    hrr: bool = False
    client_pq_sigalgs: list = field(default_factory=list)
    auth_class: str = AuthClass.UNKNOWN.value
    verdict: str = UNKNOWN
    blocker: str = ""
    notes: list = field(default_factory=list)
    # How much this finding can be trusted, independent of what it says.
    # verified     active handshake completed with an authenticated server
    # active       active probe answered by the server, peer unauthenticated
    # observed     passive, full coherent TCP opening, no integrity flags
    # partial      passive, but the capture or the stream was incomplete
    # inconsistent contradictory evidence; the verdict is withheld
    evidence: str = ""
    evidence_source: str = ""

    def to_dict(self):
        return {k: (v.value if hasattr(v, "value") else v)
                for k, v in self.__dict__.items()}


_VERSION_NAMES = {0x0304: "TLS1.3", 0x0303: "TLS1.2", 0x0302: "TLS1.1",
                  0x0301: "TLS1.0", 0x0300: "SSL3.0"}


def _vname(v):
    return _VERSION_NAMES.get(v, f"0x{v:04X}")


def _withhold(f, reason):
    """Contradictory hellos: report the contradiction, not either reading."""
    if f.selected_group:
        reason += " (the ServerHello named %s)" % f.selected_group
    f.notes.append("inconsistent handshake: " + reason +
                   "; verdict withheld, confirm with an active check")
    f.verdict = UNKNOWN
    f.blocker = ""
    f.selected_group = None
    f.kex_class = KexClass.UNKNOWN.value
    f.evidence = "inconsistent"
    return f


def classify_tls(ch, sh, src="", dst="", hrr=None) -> Finding:
    """ch: the first ClientHello. sh: the final ServerHello, or None.
    hrr: the HelloRetryRequest if one was seen.

    Only a coherent negotiation is classified. A ServerHello that selects a
    version, cipher suite or group the client never offered cannot come from
    a real TLS 1.3 handshake, so the finding says so instead of reporting
    whatever the (possibly forged or corrupted) message claims.
    """
    f = Finding(proto="tls", src=src, dst=dst, sni=ch.sni, alpn=list(ch.alpn))

    f.client_groups = [group_name(g) for g in ch.supported_groups]
    f.client_pq_groups = [group_name(g) for g in ch.supported_groups
                          if is_pq_group(g)]
    f.client_key_shares = [group_name(g) for g in ch.key_share_groups]

    pq_sigs = [s for s in ch.sig_algs if sigscheme_class(s) is AuthClass.PQ]
    f.client_pq_sigalgs = [sigscheme_name(s) for s in pq_sigs]

    client_offers_pq = bool(f.client_pq_groups)
    client_shares_pq = any(is_pq_group(g) for g in ch.key_share_groups)
    if client_offers_pq and not client_shares_pq:
        f.notes.append(
            "client lists a PQ group but sends no PQ key_share: needs a "
            "HelloRetryRequest round trip, so PQ costs an extra RTT here")

    # Authentication. In TLS 1.3 the certificate and CertificateVerify are
    # encrypted, so a passive observer cannot know how the server signed.
    # The client's offer says what the client could accept, nothing more.
    f.auth_class = AuthClass.UNKNOWN.value
    if pq_sigs:
        f.notes.append("client advertises PQ signature schemes (%s); the "
                       "server's actual signature is not visible passively"
                       % ",".join(f.client_pq_sigalgs))
    else:
        f.notes.append(
            "no PQ signature scheme offered by the client, so this client "
            "cannot accept PQ certificate authentication yet (second "
            "migration wave)")

    if sh is None and hrr is not None:
        f.hrr = True
        f.tls_version = _vname(hrr.version)
        f.cipher = cipher_name(hrr.cipher_suite)
        f.verdict = UNKNOWN
        f.notes.append(
            "server answered with a HelloRetryRequest for %s but the final "
            "ServerHello was not observed: the negotiation is not confirmed"
            % (group_name(hrr.selected_group) if hrr.selected_group is not None
               else "no group"))
        return f

    if sh is None:
        # An unanswered ClientHello is not automatically a mystery. The
        # client's own maximum version is stated in the offer, and if that is
        # below TLS 1.3 then no post-quantum key agreement was ever reachable
        # — no ServerHello needed to know it. Reporting "undetermined" here
        # hides a client that is definitively legacy.
        max_version = max(ch.versions) if ch.versions else ch.legacy_version
        f.tls_version = _vname(max_version)
        if max_version < 0x0304:
            f.verdict = LEGACY_PROTOCOL
            f.kex_class = KexClass.CLASSICAL.value
            f.blocker = "client"
            f.notes.append(
                "client offered nothing above %s, where no post-quantum key "
                "agreement is defined; the handshake was not completed, which "
                "is what a modern server does with such a client"
                % _vname(max_version))
        else:
            f.verdict = UNKNOWN
            f.notes.append(
                "client offered TLS 1.3 but no ServerHello was observed: "
                "one-sided capture, a reset, or a server that refused")
        return f

    if sh.is_hrr:
        # Called with an HRR in the ServerHello slot (older callers).
        return classify_tls(ch, None, src, dst, hrr=sh)

    f.hrr = hrr is not None
    f.tls_version = _vname(sh.version)
    f.cipher = cipher_name(sh.cipher_suite)
    f.sym_bits = cipher_strength(sh.cipher_suite)
    if sh.selected_group is not None:
        f.selected_group = group_name(sh.selected_group)

    # --- coherence: the ServerHello must answer this ClientHello --------
    if ch.cipher_suites and sh.cipher_suite not in ch.cipher_suites:
        return _withhold(f, "server chose cipher suite %s, which the client "
                            "did not offer" % f.cipher)
    if sh.version >= 0x0304 and sh.version not in ch.versions:
        return _withhold(f, "server chose %s, which the client did not offer "
                            "in supported_versions" % f.tls_version)
    if hrr is not None:
        if hrr.cipher_suite != sh.cipher_suite:
            return _withhold(f, "cipher suite changed between the "
                                "HelloRetryRequest and the ServerHello")
        if hrr.selected_group != sh.selected_group:
            return _withhold(f, "the ServerHello group differs from the one "
                                "the HelloRetryRequest asked for")
        if hrr.selected_group in ch.key_share_groups:
            return _withhold(f, "HelloRetryRequest asked for a group the "
                                "client had already sent a key share for")
    if sh.version >= 0x0304 and sh.selected_group is not None:
        if ch.supported_groups and sh.selected_group not in ch.supported_groups:
            return _withhold(f, "server selected a group the client never "
                                "offered")
        if hrr is None and sh.selected_group not in ch.key_share_groups:
            return _withhold(f, "server selected a group the client sent no "
                                "key share for, without a HelloRetryRequest")

    if sh.version < 0x0304:
        f.verdict = LEGACY_PROTOCOL
        f.kex_class = KexClass.CLASSICAL.value
        f.blocker = "server" if client_offers_pq else "both"
        f.notes.append(
            "negotiated below TLS 1.3; no PQ key agreement is defined for "
            "TLS 1.2, so this connection cannot be made PQ without a "
            "protocol upgrade")
        return f

    if sh.selected_group is not None:
        f.kex_class = group_class(sh.selected_group).value
    elif sh.psk_selected:
        f.verdict = RESUMED
        f.kex_class = KexClass.UNKNOWN.value
        f.notes.append(
            "PSK resumption without (EC)DHE: no fresh key agreement, so the "
            "session inherits the posture of the original handshake and has "
            "no forward secrecy")
        return f
    else:
        f.verdict = UNKNOWN
        f.notes.append("no key_share in ServerHello and no PSK selected")
        return f

    server_pq = is_pq_group(sh.selected_group)
    if server_pq:
        f.verdict = PQ_OK
        if group_class(sh.selected_group) is KexClass.OBSOLETE_PQ:
            f.notes.append(
                "pre-standard PQ codepoint: PQ-strength but obsoleted, "
                "migrate to X25519MLKEM768 (4588)")
        if group_class(sh.selected_group) is KexClass.PURE_PQ:
            f.notes.append(
                "pure ML-KEM without a classical component: no hedge if a "
                "lattice break appears")
    elif client_offers_pq:
        f.verdict = PQ_DOWNGRADED
        f.blocker = "server"
        f.notes.append(
            "client offered %s but server selected %s" %
            (",".join(f.client_pq_groups), f.selected_group))
    else:
        f.verdict = NO_PQ
        f.blocker = "client"

    if f.sym_bits == 128:
        f.notes.append(
            "AES-128 AEAD: acceptable today, but CNSA 2.0 requires AES-256")
    return f


def classify_ssh(client_kex, server_kex, src="", dst="") -> Finding:
    """client_kex/server_kex: ordered name-lists from the two KEXINITs."""
    f = Finding(proto="ssh", src=src, dst=dst)
    f.client_groups = list(client_kex)

    # SSH picks the first client algorithm that the server also supports.
    server_set = set(server_kex)
    selected = next((a for a in client_kex if a in server_set), None)
    f.selected_group = selected
    client_pq = [a for a in client_kex
                 if ssh_kex_class(a) in (KexClass.HYBRID_PQ,
                                         KexClass.OBSOLETE_PQ)]
    server_pq = [a for a in server_kex
                 if ssh_kex_class(a) in (KexClass.HYBRID_PQ,
                                         KexClass.OBSOLETE_PQ)]
    f.client_pq_groups = client_pq

    if selected is None:
        f.verdict = UNKNOWN
        f.notes.append("no common key exchange algorithm")
        return f

    f.kex_class = ssh_kex_class(selected).value
    # RFC 4253 7.1 makes the choice deterministic from the two lists, so
    # this is exactly what the exchange will use if it completes; it is not
    # proof that it did complete.
    f.notes.append("key exchange inferred from both KEXINIT lists "
                   "(RFC 4253 7.1); completion not observed")
    if ssh_kex_class(selected) in (KexClass.HYBRID_PQ, KexClass.OBSOLETE_PQ):
        f.verdict = PQ_OK
    elif client_pq and not server_pq:
        f.verdict = PQ_DOWNGRADED
        f.blocker = "server"
        f.notes.append("server offers no PQ kex; needs OpenSSH >= 9.9 for "
                       "mlkem768x25519-sha256")
    elif server_pq and not client_pq:
        f.verdict = SERVER_ONLY_PQ
        f.blocker = "client"
    elif client_pq and server_pq:
        f.verdict = PQ_DOWNGRADED
        f.blocker = "ordering"
        f.notes.append("both sides support PQ but client preference order "
                       "put a classical algorithm first")
    else:
        f.verdict = NO_PQ
        f.blocker = "both"
    return f


def _endpoint(host, port):
    """host:port, bracketing IPv6 so the port stays unambiguous."""
    return f"[{host}]:{port}" if ":" in str(host) else f"{host}:{port}"


def classify_probe(result, host, port) -> Finding:
    """A probe offers every group we know, so a classical answer means the
    server genuinely cannot do PQ — not that a client under-asked."""
    f = Finding(proto="tls-probe", src="pqscan", dst=_endpoint(host, port),
                evidence="active", evidence_source="probe")
    f.selected_group = result.get("preferred_group")
    f.tls_version = result.get("negotiated_version") or ""
    f.auth_class = result.get("auth_class") or AuthClass.UNKNOWN.value
    status = result.get("status") or ""

    if result.get("preferred_is_pq"):
        f.verdict = PQ_OK
        f.kex_class = KexClass.HYBRID_PQ.value
    elif status == "tls12_fallback":
        f.verdict = LEGACY_PROTOCOL
        f.kex_class = KexClass.CLASSICAL.value
        f.blocker = "server"
        f.notes.append("refused TLS 1.3; no PQ key agreement is reachable")
    elif f.selected_group:
        f.verdict = PQ_DOWNGRADED
        f.kex_class = KexClass.CLASSICAL.value
        f.blocker = "server"
        f.notes.append(f"offered every known group, server chose "
                       f"{f.selected_group}")
    else:
        f.verdict = UNKNOWN
        f.notes.append(f"probe inconclusive ({status})")

    sig = result.get("cert_sig_alg")
    if sig:
        f.notes.append(f"certificate signed with {sig}")
    if result.get("supported_groups"):
        f.client_groups = list(result["supported_groups"])
    return f


def classify_ssh_server(kex, host, port, banner=None) -> Finding:
    """Server-side SSH inventory: what the daemon is willing to negotiate."""
    f = Finding(proto="ssh-probe", src="pqscan", dst=_endpoint(host, port),
                evidence="active", evidence_source="probe")
    f.client_groups = list(kex)
    pq = [a for a in kex if ssh_kex_class(a) in (KexClass.HYBRID_PQ,
                                                 KexClass.OBSOLETE_PQ)]
    f.client_pq_groups = pq
    f.selected_group = kex[0] if kex else None
    if pq:
        f.verdict = PQ_OK
        f.kex_class = KexClass.HYBRID_PQ.value
        f.notes.append("server offers " + ", ".join(pq))
    else:
        f.verdict = NO_PQ
        f.kex_class = KexClass.CLASSICAL.value
        f.blocker = "server"
        f.notes.append("no PQ key exchange offered; OpenSSH 9.9+ provides "
                       "mlkem768x25519-sha256")
    if banner:
        f.notes.append(banner)
    return f


def classify_ikev2(info, src="", dst="") -> Finding:
    """RFC 9370 puts the post-quantum part in ADDKE transform types 6-12,
    which share Transform Type 4's ID registry. A PQ method in either place
    counts; in ADDKE it is hybrid, in KE alone it is pure PQ."""
    from .proto import ADDKE_TYPES, TRANSFORM_KE, ike_is_pq, ike_method

    f = Finding(proto="ikev2", src=src, dst=dst)
    ke = [tid for ttype, tid in info["transforms"] if ttype == TRANSFORM_KE]
    addke = [tid for ttype, tid in info["transforms"] if ttype in ADDKE_TYPES]
    f.client_groups = [ike_method(t) for t in ke]
    pq_ke = [t for t in ke if ike_is_pq(t)]
    pq_add = [t for t in addke if ike_is_pq(t)]
    f.client_pq_groups = [ike_method(t) for t in pq_ke + pq_add]

    if pq_add:
        f.verdict = PQ_OK
        f.kex_class = KexClass.HYBRID_PQ.value
        f.selected_group = "+".join(
            [ike_method(ke[0])] if ke else [] ) + "+" + \
            "+".join(ike_method(t) for t in pq_add)
        f.notes.append("additional key exchange proposed: " +
                       ", ".join(ike_method(t) for t in pq_add))
    elif pq_ke:
        f.verdict = PQ_OK
        f.kex_class = KexClass.PURE_PQ.value
        f.selected_group = ike_method(pq_ke[0])
        f.notes.append("post-quantum key exchange with no classical "
                       "component; no hedge if the lattice assumption falls")
    elif ke:
        f.verdict = NO_PQ
        f.kex_class = KexClass.CLASSICAL.value
        f.blocker = "both"
        f.selected_group = ike_method(ke[0])
        f.notes.append("no RFC 9370 additional key exchange proposed; an "
                       "IPsec tunnel is long-lived traffic, so this is "
                       "prime harvest-now-decrypt-later material")
    else:
        f.verdict = UNKNOWN
        f.notes.append("IKEv2 exchange with no readable SA proposal")
    if info.get("exchange") == 43:
        f.notes.append("IKE_INTERMEDIATE observed, so additional key "
                       "exchanges are in use")
    return f


def classify_wireguard(info, src="", dst="") -> Finding:
    f = Finding(proto="wireguard", src=src, dst=dst)
    f.selected_group = "Noise IKpsk2 (Curve25519)"
    f.kex_class = KexClass.CLASSICAL.value
    f.verdict = NO_PQ
    f.blocker = "both"
    f.notes.append(
        "WireGuard's handshake is Curve25519 only; there is no post-quantum "
        "option in the protocol")
    f.notes.append(
        "a configured PresharedKey would give harvest-now-decrypt-later "
        "resistance, but it is mixed into the chaining key and is not "
        "observable from the wire — check the peer configuration to be sure")
    return f


def classify_quic(info, src="", dst="") -> Finding:
    f = Finding(proto="quic", src=src, dst=dst)
    f.tls_version = "QUIC " + info["name"]
    f.verdict = UNKNOWN
    f.kex_class = KexClass.UNKNOWN.value
    f.notes.append(
        "QUIC observed but not classified: the ClientHello sits in a CRYPTO "
        "frame under header protection, which needs AES to remove")
    f.notes.append(
        "this endpoint is a genuine blind spot rather than a clean result — "
        "probe it actively to learn its posture")
    return f


def classify_eapol(info, src="", dst="") -> Finding:
    f = Finding(proto="eapol", src=src, dst=dst)
    f.selected_group = info.get("eapol_type", "")
    f.kex_class = KexClass.CLASSICAL.value
    f.verdict = NO_PQ
    f.blocker = "both"
    f.notes.append("802.1X/MACsec key agreement derives from a pre-shared or "
                   "EAP-derived CAK; no post-quantum option is standardised")
    return f


EVIDENCE_RANK = {"": 0, "inconsistent": 0, "partial": 1, "observed": 2,
                 "active": 3, "verified": 4}
DEFAULT_PASS_EVIDENCE = ("verified",)


def apply_policy(finding: Finding, policy: dict) -> str:
    """Return 'pass' | 'unverified' | 'warn' | 'fail' for a finding.

    A finding can only *pass* on evidence listed in
    policy["pass_requires_evidence"] (default: verified, i.e. an active,
    authenticated handshake from PQVerify). A passive sighting of post-
    quantum key agreement is reported as 'unverified', never as compliant:
    a passive sensor cannot rule out an on-path substitution. Negative
    results keep failing on passive evidence, because the cost of a false
    alarm is an investigation, not a false assurance.
    """
    required = set(policy.get("required_groups", []))
    forbidden = set(policy.get("forbidden_groups", []))
    min_sym = policy.get("min_symmetric_bits", 0)
    fail_on = set(policy.get("fail_on_verdicts", [NO_PQ, PQ_DOWNGRADED,
                                                 LEGACY_PROTOCOL]))
    warn_on = set(policy.get("warn_on_verdicts", [RESUMED, SERVER_ONLY_PQ,
                                                 UNKNOWN]))

    if finding.selected_group and finding.selected_group in forbidden:
        return "fail"
    if required and finding.selected_group not in required:
        return "fail"
    if finding.verdict in fail_on:
        return "fail"
    if min_sym and finding.sym_bits and finding.sym_bits < min_sym:
        return "warn"
    if finding.verdict in warn_on:
        return "warn"
    allowed = policy.get("pass_requires_evidence", DEFAULT_PASS_EVIDENCE)
    allowed = {allowed} if isinstance(allowed, str) else set(allowed)
    if finding.evidence not in allowed:
        return "unverified"
    return "pass"
