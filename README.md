# Finova — Bank Account Management System

A simulated core-banking system featuring a **C ledger engine** (`bank.c`) and a **static web interface** (`index.html`, `style.css`, `app.js`).

> **Disclaimer:** Finova is currently a local software simulation for testing and demonstration purposes. It is not a licensed financial institution and does not connect to real bank accounts or live money rails.

---

## Features

- **Account Management:** Create Savings or Checking accounts, check balances, freeze/unfreeze accounts, and close zero-balance accounts.
- **Transactions:** Deposit, withdraw, and execute atomic account-to-account transfers with shared reference IDs (`TXN-...`).
- **Verification & Security:**
  - **Sandbox / Demo Accounts:** Preloaded accounts ready for immediate testing.
  - **New Accounts:** Require teller PIN authorization, a `KYC-...` verification reference, applicant confirmation, and 4-digit PIN confirmation.
  - **PIN Lockout:** Locks an account after 3 failed PIN attempts.
- **Audit Ledger:** Tracks completed and declined transactions with filtering, search, and CSV statement export.

---

## Quick Start

### Run the C Program
```bash
gcc -Wall -Wextra -Wpedantic -Werror bank.c -o bank
./bank
