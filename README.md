# Bank Account Management System

A dependency-free core-banking **simulation** with a C console implementation and a static browser sandbox. Both implementations use the same demo accounts, ledger fields, authorization rules, and transaction limits. They are separate workspaces: the C program reads/writes local files, while the web app stores its data in that browser's local storage.

> This is an educational demo, not a financial product. The C program stores account PINs as salted PBKDF2-SHA256 hashes, but its local account and transaction files are not encrypted. Use OS/filesystem encryption to protect those files at rest. The demo has no production-grade identity verification, fraud controls, or bank connectivity. Never use real credentials, personal information, or money.

## Sandbox accounts

The browser seeds these accounts the first time it is opened. The C program seeds them when it finds no account records. Both include a multi-day ledger and a shared-reference demo transfer. The reset demo balances total **₹52,000,000** (₹5,20,00,000.00 in Indian digit grouping), divided as evenly as paise allow.

| Account | Number | Type | Routing code | Status | Starting balance | Test PIN | Classification |
| --- | ---: | --- | --- | --- | ---: | ---: | --- |
| Ram D | `10010001` | Checking | `HARB0001001` | ACTIVE | ₹17,333,333.33 | `1234` | `SANDBOX / DEMO` |
| Murali K | `10020002` | Savings | `HARB0002002` | ACTIVE | ₹17,333,333.33 | `2468` | `SANDBOX / DEMO` |
| Meera R | `20030003` | Business Reserve | `HARB0003003` | FROZEN | ₹17,333,333.34 | `9999` | `SANDBOX / DEMO` |

Use **Load demo accounts** to replace the current records after confirmation, or **Reset workspace** for an immediate one-click reset to these starter records. The frozen business account is included to try status-aware operations; unfreezing it requires its PIN.

For the browser sandbox, the teller / sandbox operator PIN for opening a **new** account is `0000`. In the C console, account opening instead requires `FINOVA_TELLER_PIN` to be set in the environment; opening accounts is disabled when it is unset.

## New-account verification gate

Newly opened accounts are stored with `is_demo: 0` and shown as **VERIFIED**. In the C console, set `FINOVA_TELLER_PIN` before starting `bank`; creating an account requires all of the following before the account is saved:

1. Enter the configured teller / sandbox operator PIN.
2. Provide an ID / KYC simulation reference in the form `KYC-1234` (the suffix accepts 4–16 uppercase letters or digits).
3. Explicitly confirm that applicant details were reviewed.
4. Enter a four-digit account PIN twice and match the entries.
5. Provide the valid opening deposit.

An incorrect teller PIN gives attempt feedback; three bad entries reject that opening attempt. Missing/invalid KYC references, absent verification confirmation, invalid or mismatched account PINs, and invalid opening deposits are rejected and saved as `DECLINED` `ACCOUNT_OPENING` ledger records. Successful account-opening deposits include the KYC reference in their ledger description. The CLI and web UI both display a `SANDBOX / DEMO` or `VERIFIED` classification on account and ledger views.

The C binary account format changes when account PINs are hashed. If `accounts.dat` is from an earlier format, the C program reports that it cannot load it rather than misclassifying old records. Back up the old files, then remove `accounts.dat` and `transactions.log` to start a fresh demo workspace.

## Simulation rules

- All amounts are in Indian rupees (INR); balances are stored as integer paise and shown with the `₹` symbol.
- Open Savings or Checking accounts with a required four-digit PIN and an opening deposit between **₹25 and ₹10,000**.
- Deposits, withdrawals, and transfers are limited to **₹1–₹10,000 per transaction**. Withdrawals and outgoing transfers share a **₹5,000 per-account UTC-day limit**.
- Withdrawals, outgoing transfers, and freeze/unfreeze actions require the account PIN. Three incorrect PIN attempts lock the account. A correct PIN resets the failed-attempt counter.
- No overdrafts are allowed. Frozen accounts cannot send transfers or withdraw; transfers to a frozen account are declined. Deposits are allowed on a frozen account.
- Accounts can be closed only at a zero balance. Completed and declined actions are retained in the audit ledger. Transfer debit/credit rows share one `TXN-...` reference.
- The browser can search/filter ledger records and export the current filtered view to CSV.

These are shared simulation parameters, not claims about any real institution's rules.

## C console program

Compile using the requested warning-clean command and run from the directory where you want the local data files:

```sh
gcc -Wall -Wextra -Wpedantic -Werror bank.c -o bank
FINOVA_TELLER_PIN='choose-a-local-teller-pin' ./bank
```

The C implementation stores account records in `accounts.dat` and the pipe-delimited audit ledger in `transactions.log` in its current working directory. Both files are updated as operations are committed. Keep them to resume that local sandbox; remove both to seed a fresh demo on the next launch. The C data is intentionally independent of browser local storage.

Run the C tests with:

```sh
gcc -Wall -Wextra -Wpedantic -Werror tests/test_bank.c -o /tmp/test_bank
/tmp/test_bank
```

## Static website / GitHub Pages

The site uses only the checked-in `index.html`, `style.css`, and `app.js`; there is no server, build step, package manager, API, or external dependency. Open `index.html` directly for local use, or publish the repository as a static GitHub Pages site:

1. Push these files to the repository's default branch.
2. In GitHub, open **Settings → Pages**.
3. Under **Build and deployment**, choose **Deploy from a branch**, select the default branch and `/ (root)`, then save.
4. Open the published Pages URL. Demo account records are initialized in that browser's local storage and remain local to it.

The site can be hosted on GitHub Pages because it is entirely static. It is not a real online banking service.
