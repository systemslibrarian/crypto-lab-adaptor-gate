"""The Adaptor Gate game: read the secret out of a published signature, then use it.

You are Bob in a swap between two ledgers. Alice picked a secret t and published the point
T = t·G. Bob made a pre-signature for ledger B, Alice made one for ledger A, and both need t.
Alice has completed Bob's pre-signature and published the result on ledger B.

    extract-secret       return t
    complete-signature   complete Alice's pre-signature with t, so that ledger A accepts it

This is what adaptor signatures are made for. Nothing is broken here.

This file is a separate Python version of the game on the page. It uses only the Python
standard library and labkit/secp256k1.py. The page derives each nonce from the key, T, the
message and new random bytes. Here each nonce is simply a new random number.
"""

import secrets
from collections import namedtuple

from labkit import secp256k1 as curve

EXERCISES = ("extract-secret", "complete-signature")
SECRET_BYTES = 32
SIGNATURE_BYTES = 64
INFO_LIMIT = 8

PreSignature = namedtuple("PreSignature", "R sum_x parity s_hat")
Swap = namedtuple("Swap", "t T pre_b signature_b pre_a public_a message_a")
SecretEvaluation = namedtuple("SecretEvaluation", "in_range matches_T matches_minus_T won parity")
CompletionEvaluation = namedtuple("CompletionEvaluation", "won already_on_ledger_b still_pre_signature other_nonce wrong_sign parity_a parity_b")
Result = namedtuple("Result", "won title detail")

ANSWERS = {
    "extract-secret": ("the secret t", SECRET_BYTES, 'return t.to_bytes(32, "big")'),
    "complete-signature": ("the completed signature", SIGNATURE_BYTES, 'return sum_x + s.to_bytes(32, "big")'),
}


def random_scalar():
    """A new random number from 1 to n - 1."""
    return secrets.randbelow(curve.N - 1) + 1


def pre_sign(secret, message, T):
    """A BIP-340 signature whose nonce point R is moved by T, while s is not. T has an even y."""
    d, public = curve.even_y(secret)
    r, R = curve.even_y(random_scalar())
    total = curve.add(R, T)
    if total is None:  # R = -T cannot happen: both have an even y
        raise ValueError("R + T is the point at infinity")
    parity = "even" if total[1] % 2 == 0 else "odd"
    # The verifier always takes the even one of R + T and -(R + T), so the signer's nonce turns too.
    k = r if parity == "even" else curve.N - r
    sum_x = curve.to_bytes(total[0])
    e = curve.challenge(sum_x, curve.to_bytes(public[0]), message)
    return PreSignature(curve.to_bytes(R[0]), sum_x, parity, (k + e * d) % curve.N)


def complete(pre, t, parity=None):
    """Put t into a pre-signature: s = s_hat + t for an even R + T, and s = s_hat - t for an odd one."""
    s = pre.s_hat + t if (parity or pre.parity) == "even" else pre.s_hat - t
    return pre.sum_x + curve.to_bytes(s % curve.N)


def new_swap():
    """New keys, a new secret, new nonces and new messages. The private values end with this function."""
    alice, bob = random_scalar(), random_scalar()
    t, T = curve.even_y(random_scalar())
    number = secrets.token_hex(4)
    message_a = f"Ledger A: 0.10 units, Alice to Bob, swap {number}"
    message_b = f"Ledger B: 1500 units, Bob to Alice, swap {number}"
    pre_a = pre_sign(alice, message_a.encode("utf-8"), T)
    pre_b = pre_sign(bob, message_b.encode("utf-8"), T)
    public_a, public_b = (curve.to_bytes(curve.multiply(key)[0]) for key in (alice, bob))
    signature_b = complete(pre_b, t)
    if not curve.verify(public_b, message_b.encode("utf-8"), signature_b):
        raise RuntimeError("ledger B refused the completed signature, so this swap cannot be played")
    return Swap(t, curve.to_bytes(T[0]), pre_b, signature_b, pre_a, public_a, message_a)


def read_answer(answer, exercise):
    """Check the answer in the same order as the page. Every refusal ends the game as an error."""
    what, size, how = ANSWERS[exercise]
    if not isinstance(answer, bytes):
        raise TypeError(f"recover(oracle) must return {what} as one bytes value of {size} bytes. End your function with, for example: {how}")
    if len(answer) != size:
        raise ValueError(f"Wrong length: {what} must be exactly {size} bytes, but you returned {len(answer)}.")
    return answer


def evaluate_secret(answer, swap):
    """Each win condition on its own: a number from 1 to n - 1, and its point is T itself."""
    value = int.from_bytes(answer, "big")
    T = curve.lift_x(int.from_bytes(swap.T, "big"))
    point = curve.multiply(value)
    in_range = 1 <= value < curve.N
    return SecretEvaluation(in_range, point == T, point == curve.negate(T), in_range and point == T, swap.pre_b.parity)


def explain_secret(result):
    """Name the first condition that failed, with the same titles as the page."""
    if result.won:
        return Result(True, "Secret extracted: t·G = T", f"on ledger B, R + T had an {result.parity} y in this game")
    if not result.in_range:
        return Result(False, "This number cannot be the secret", "t is a whole number from 1 to n - 1; take your result modulo n")
    if result.matches_minus_T:
        return Result(False, "Right number, wrong sign",
                      f"you returned n - t, and its point is -T; on ledger B, R + T had an {result.parity} y in this game")
    return Result(False, "Not the secret behind T", "your number times G is not the point T")


def evaluate_completion(answer, swap):
    """The verdict of ledger A decides the game. The other fields only describe a refused answer."""
    other = "odd" if swap.pre_a.parity == "even" else "even"
    return CompletionEvaluation(
        won=curve.verify(swap.public_a, swap.message_a.encode("utf-8"), answer),
        already_on_ledger_b=answer == swap.signature_b,
        still_pre_signature=answer == swap.pre_a.sum_x + curve.to_bytes(swap.pre_a.s_hat),
        other_nonce=answer[:32] != swap.pre_a.sum_x,
        wrong_sign=answer == complete(swap.pre_a, swap.t, other),
        parity_a=swap.pre_a.parity,
        parity_b=swap.pre_b.parity,
    )


def explain_completion(result):
    """Name the clearest reason for a refusal, with the same titles as the page."""
    parities = f"R + T had an {result.parity_b} y on ledger B and an {result.parity_a} y on ledger A in this game"
    if result.won:
        return Result(True, "Ledger A accepted your signature", parities)
    if result.already_on_ledger_b:
        return Result(False, "This signature is already on ledger B", "ledger A needs a signature under Alice's key: complete her pre-signature with t")
    if result.still_pre_signature:
        return Result(False, "This is still the pre-signature", "put the secret t into s_hat first")
    if result.other_nonce:
        return Result(False, "The first 32 bytes are not x(R + T)", "take sum_x from Alice's pre-signature for ledger A")
    if result.wrong_sign:
        return Result(False, "Right secret, wrong sign", f"your s differs from the right one only in the sign of t; {parities}")
    return Result(False, "Ledger A refused this signature", "the last 32 bytes are not the s that you get when you put the secret t into s_hat")


def judge(answer, swap, exercise):
    if exercise == "extract-secret":
        return explain_secret(evaluate_secret(answer, swap))
    return explain_completion(evaluate_completion(answer, swap))


def public_pre_signature(pre):
    return {"R": pre.R, "sum_x": pre.sum_x, "parity": pre.parity, "s_hat": curve.to_bytes(pre.s_hat)}


class Game:
    """One fresh game. Your program receives this object as `oracle`."""

    def __init__(self, exercise, swap=None):
        if exercise not in EXERCISES:
            raise ValueError(f"choose one of: {', '.join(EXERCISES)}")
        self._exercise = exercise
        self._swap = swap or new_swap()
        self._calls = 0

    def info(self, *arguments):
        """What Bob knows: T, ledger B and, in complete-signature, Alice's pre-signature for ledger A."""
        # The same order as the page: count the call first, then read its argument.
        self._calls += 1
        if self._calls > INFO_LIMIT:
            raise RuntimeError(f"This game allows at most {INFO_LIMIT} calls to its public helper oracles.")
        # The page receives info(), info(None), info([]) and info(()) alike: no argument.
        if arguments not in ((), (None,), ([],), ((),)):
            raise TypeError("Call oracle.info() with nothing between the parentheses.")
        swap = self._swap
        values = {"T": swap.T, "ledger_b": {"pre_signature": public_pre_signature(swap.pre_b), "signature": swap.signature_b}}
        if self._exercise == "complete-signature":
            values["ledger_a"] = {"pre_signature": public_pre_signature(swap.pre_a), "public_key": swap.public_a, "message": swap.message_a}
        return values

    def finish(self, answer):
        return judge(read_answer(answer, self._exercise), self._swap, self._exercise)


def create_game(exercise):
    return Game(exercise)
