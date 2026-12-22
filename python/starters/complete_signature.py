N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141  # the group order n


def number(data):
    """32 bytes -> a whole number, most significant byte first."""
    return int.from_bytes(data, "big")


def recover(oracle) -> bytes:
    info = oracle.info()
    pre_b = info["ledger_b"]["pre_signature"]    # yours, for ledger B
    signature_b = info["ledger_b"]["signature"]  # Alice completed it and published this
    pre_a = info["ledger_a"]["pre_signature"]    # Alice's, for ledger A: t is still missing
    print("the message on ledger A:", info["ledger_a"]["message"])
    print("ledger B: R + T has an", pre_b["parity"], "y")
    print("ledger A: R + T has an", pre_a["parity"], "y")

    # TODO: get the secret t from ledger B, as in the first exercise.
    # Then use t to turn s_hat of ledger A into the s of the completed signature.
    # For now this returns the pre-signature unchanged, and ledger A refuses it.
    s = number(pre_a["s_hat"])
    return pre_a["sum_x"] + s.to_bytes(32, "big")
