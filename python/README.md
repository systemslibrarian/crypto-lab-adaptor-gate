# Adaptor Gate Python kit

This kit plays the same games as the
[Challenge on the page](https://systemslibrarian.github.io/crypto-lab-adaptor-gate/#challenge),
on your own computer. You need Python 3.10 or newer. There is nothing to install.

## Start here

1. Open `starters/extract_secret.py` and read it. It reads the two numbers that you need
   and prints them.
2. Run it. It returns the wrong number, so it wins no games yet.

   ```sh
   python3 run_game.py starters/extract_secret.py
   ```

3. Change `recover` until it wins every game. A program that wins about half of the games is
   close: read what the lost games say.
4. Then do the same with `starters/complete_signature.py`.

On Windows, type `py` instead of `python3`.

## The story

Alice and Bob swap coins on two ledgers. You are Bob. Alice picked a secret number t and showed
you the point T = t·G. You made a pre-signature for ledger B, and Alice made one for ledger A.
A pre-signature is a signature that is not valid yet: the secret t is still missing. Alice has now
put t into your pre-signature and published the completed signature on ledger B.

Nothing is broken here. An adaptor signature is made so that this publication gives t to the
holder of the pre-signature.

## The exercises

| Exercise | Your program receives from `oracle.info()` | It must return |
| --- | --- | --- |
| `extract-secret` | `T`; `ledger_b` with your `pre_signature` and Alice's published `signature` | t, as 32 bytes, most significant byte first |
| `complete-signature` | the same, and `ledger_a` with Alice's `pre_signature`, her `public_key` and the `message` | the 64-byte signature for ledger A: x(R + T), then s |

Every `pre_signature` holds `R`, `sum_x`, `parity` and `s_hat`. The number `s_hat` is written ŝ
on the page. `sum_x` is x(R + T), the x-coordinate of the point R + T. `parity` is "even" or "odd"
and describes the y-coordinate of the same point. `R`, `sum_x`, `s_hat` and `T` are 32 bytes each.
A `signature` is 64 bytes: x(R + T), then s.

You win `extract-secret` when

1. your number is from 1 to n − 1, where n is the order of the group, and
2. your number times G is exactly the point T. The point −T has the same x and another y, so
   n − t does not win.

You win `complete-signature` when ledger A accepts your signature: it must pass BIP-340
verification with Alice's public key and the message of ledger A.

Every game makes new keys, a new t, new nonces and new messages. You may call `oracle.info()` up
to 8 times per game, and you return one answer.

`run_game.py` prints what happened in each game, then your success rate with a 95% interval.
Add `--trials 20` to play more games.

As on the page, your program runs in its own Python process and gets only the methods of the oracle.
The secret values stay in the other process. Your program may use 4 seconds for each game. An error, a
broken rule or more time than that ends the whole run, and the stopped game is not a win and not a loss.

## What is in the kit

- `starters/`: one program for each exercise, for you to finish.
- `solutions/`: one worked answer for each exercise. Try it yourself first.
- `oracle.py`: Alice, Bob, the two ledgers and the rules of the games.
- `run_game.py`: plays the games and counts the wins.
- `labkit/separate_process.py`: runs your program in its own process.
- `labkit/`: the curve code that judges your answer, and small helper functions. You do not
  need to read it.
- `tests/` and `fixtures/`: checks for the kit itself, with the published BIP-340 test vectors.
  Run them with `python3 -m unittest discover -s tests`.

The curve code here is a slow teaching program, and the ledgers are models. Never use this kit
for a real key.
