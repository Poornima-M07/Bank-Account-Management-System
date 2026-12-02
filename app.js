"use strict";

const STORAGE_KEY = "harbor-core-banking-sandbox-v3";
// Client-side sandbox convenience only; this hash is not a secure server-side teller credential.
const TELLER_PIN_SALT = "finova-sandbox-teller-v1";
const TELLER_PIN_HASH = "4cb4360cf44432c5a820f97244aba709df2ca7b758b0982cfb5b1ccd4d1d4328";
const MIN_CENTS = 100;
const OPENING_MIN_CENTS = 2500;
const MAX_TRANSACTION_CENTS = 1000000;
const DAILY_WITHDRAWAL_CENTS = 500000;
const MAX_BALANCE_CENTS = Number.MAX_SAFE_INTEGER;
const DEMO_CHECKING_BALANCE = 1733333333;
const DEMO_SAVINGS_BALANCE = 1733333333;
const DEMO_RESERVE_BALANCE = 1733333334;
const MAX_ACCOUNTS = 1000;
const MAX_TRANSACTIONS = 100000;
const MAX_ID = 2147483647;
const DEMO_ACCOUNT_NAMES = new Map([
  [10010001, "Ram D"],
  [10020002, "Murali K"],
  [20030003, "Meera R"]
]);
const SANDBOX_ACCOUNTS_GUIDANCE = [
  "Demo accounts and test PINs:",
  "Ram D — #10010001, Checking, ACTIVE — PIN 1234",
  "Murali K — #10020002, Savings, ACTIVE — PIN 2468",
  "Meera R — #20030003, Business Reserve, FROZEN — PIN 9999",
  "Teller PIN 0000 is only for opening a sandbox account. These are demo credentials, never real banking credentials."
].join("\n");

const $ = selector => document.querySelector(selector);
const elements = {
  notice: $("#notice"),
  accountCount: $("#account-count"),
  accountCountBadge: $("#account-count-badge"),
  combinedBalance: $("#combined-balance"),
  transactionCount: $("#transaction-count"),
  accountsBody: $("#accounts-body"),
  accountsEmpty: $("#accounts-empty"),
  transactionsBody: $("#transactions-body"),
  transactionsEmpty: $("#transactions-empty"),
  ledgerCount: $("#ledger-count"),
  createForm: $("#create-form"),
  holderName: $("#holder-name"),
  accountProduct: $("#account-product"),
  tellerPin: $("#teller-pin"),
  kycReference: $("#kyc-reference"),
  verificationConfirmed: $("#verification-confirmed"),
  accountPin: $("#account-pin"),
  accountPinConfirmation: $("#account-pin-confirmation"),
  openingDeposit: $("#opening-deposit"),
  moneyForm: $("#money-form"),
  moneyAccount: $("#money-account"),
  moneyAmount: $("#money-amount"),
  moneyNote: $("#money-note"),
  moneyPin: $("#money-pin"),
  depositButton: $("#deposit-button"),
  withdrawButton: $("#withdraw-button"),
  transferForm: $("#transfer-form"),
  transferFrom: $("#transfer-from"),
  transferTo: $("#transfer-to"),
  transferAmount: $("#transfer-amount"),
  transferNote: $("#transfer-note"),
  transferPin: $("#transfer-pin"),
  statusAccount: $("#status-account"),
  statusPin: $("#status-pin"),
  toggleStatus: $("#toggle-status"),
  closeAccount: $("#close-account"),
  unlockAccount: $("#unlock-account"),
  balanceForm: $("#balance-form"),
  balanceAccount: $("#balance-account"),
  balanceResult: $("#balance-result"),
  filterSearch: $("#filter-search"),
  filterAccount: $("#filter-account"),
  filterType: $("#filter-type"),
  filterStatus: $("#filter-status"),
  loadDemo: $("#load-demo"),
  resetWorkspace: $("#reset-workspace"),
  downloadCsv: $("#download-csv"),
  finovaiPanel: $("#finovai-panel"),
  finovaiToggle: $("#finovai-toggle"),
  finovaiClose: $("#finovai-close"),
  finovaiMessages: $("#finovai-messages"),
  finovaiForm: $("#finovai-form"),
  finovaiInput: $("#finovai-input")
};

let state = { accounts: [], transactions: [] };
let storageReady = true;
let tellerFailedAttempts = 0;
let finovaiCloseTimer;

function showNotice(message, kind = "") {
  elements.notice.textContent = message;
  elements.notice.className = `notice${kind ? ` ${kind}` : ""}`;
  elements.notice.hidden = false;
}

function finovaiAnswer(question) {
  const text = question.toLowerCase();
  if (/\b(sandbox|demo|sample)\s+accounts?\b|\baccounts?\s+(sandbox|demo)\b/.test(text)) {
    return {
      message: SANDBOX_ACCOUNTS_GUIDANCE,
      target: "accounts-panel",
      label: "Go to account register"
    };
  }
  if (/\b(transfer|send money|move money)\b/.test(text)) {
    return {
      message: "Use Transfer funds to choose the sender and recipient, enter an amount and note, then provide the sender’s PIN. Transfers are limited to ₹1–₹10,000 per transaction and count toward the sender’s ₹5,000 daily withdrawal limit.",
      target: "transfer-form",
      label: "Go to Transfer funds"
    };
  }
  if (/\b(withdraw|withdrawal)\b/.test(text)) {
    return {
      message: "In Deposit or withdraw, select an account, enter the amount, and choose Withdraw. A correct account PIN is required. Withdrawals are limited to ₹1–₹10,000 per transaction and ₹5,000 per account per UTC day.",
      target: "money-form",
      label: "Go to Deposit or withdraw"
    };
  }
  if (/\b(view|list|show|find|where)\b.*\b(accounts|account list|register)\b|\b(accounts|account list|register)\b.*\b(view|list|show|find)\b/.test(text)) {
    return {
      message: "The account register is at the top of the main column. It shows account type, status, verification, and available balance.",
      target: "accounts-panel",
      label: "Go to account register"
    };
  }
  if (/\b(deposit|add money)\b/.test(text)) {
    return {
      message: "In Deposit or withdraw, select an account, enter an amount from ₹1 to ₹10,000, and choose Deposit. Deposits do not require an account PIN in this simulation.",
      target: "money-form",
      label: "Go to Deposit or withdraw"
    };
  }
  if (/\b(open|create|new)\b.*\b(account|customer)\b|\b(account|customer)\b.*\b(open|create)\b/.test(text)) {
    return {
      message: "Create account is in the right-hand account opening panel. The sandbox asks for a holder name, product, teller PIN (demo: 0000), KYC reference, verification confirmation, a matching four-digit account PIN, and an opening deposit of ₹25–₹10,000.",
      target: "create-form",
      label: "Go to Create account"
    };
  }
  if (/\b(balance|available funds)\b/.test(text)) {
    return {
      message: "Use Check a balance near the bottom of the operations column, select an open account, and choose Show balance. You can also use an account’s Check balance action in the account register.",
      target: "balance-form",
      label: "Go to Check a balance"
    };
  }
  if (/\b(card|debit card|credit card)\b/.test(text)) {
    return {
      message: "Card controls aren’t available in this banking sandbox. You can manage account status instead: freeze or unfreeze an account, close a zero-balance account, or unlock a demo account.",
      target: "status-form",
      label: "Go to Manage account status"
    };
  }
  if (/\b(freeze|unfreeze|locked|unlock|close account|account status|account controls)\b/.test(text)) {
    return {
      message: "Use Manage account status in the operations column. Freeze/unfreeze requires the account PIN; closing is allowed only at a zero balance. Unlock account is available for locked demo accounts.",
      target: "status-form",
      label: "Go to Manage account status"
    };
  }
  if (/\b(limits?|maximum|minimum|rule|fee|cost)\b/.test(text)) {
    return {
      message: "Sandbox rules: deposits, withdrawals, and transfers are ₹1–₹10,000 per transaction; withdrawals and outgoing transfers share a ₹5,000 per-account UTC-day limit. New accounts need an opening deposit of ₹25–₹10,000. These are demo rules, not real bank terms."
    };
  }
  if (/\b(ledger|histories|history|statements?|transactions?|csv|export)\b/.test(text)) {
    return {
      message: "The Transaction ledger is below the account register. Search or filter by account, type, or status; Download CSV statement exports the currently filtered entries.",
      target: "transactions-panel",
      label: "Go to Transaction ledger"
    };
  }
  if (/\b(pin|password|credential|security)\b/.test(text)) {
    return {
      message: SANDBOX_ACCOUNTS_GUIDANCE,
      target: "accounts-panel",
      label: "Go to account register"
    };
  }
  if (/\b(reset|demo|sandbox|sample account)\b/.test(text)) {
    return {
      message: "Load Demo / Sandbox Accounts or Reset workspace at the top to restore the sample records. Both actions ask for the demo teller PIN (0000) and confirmation. Reset replaces this browser’s sandbox data.",
      target: "load-demo",
      label: "Go to demo controls"
    };
  }
  if (/\b(account|accounts|list|navigation|navigate|where|help|start|hello|hi)\b/.test(text)) {
    return {
      message: "The account register and transaction ledger are in the main column. Account opening, deposits, withdrawals, transfers, status changes, and balance lookup are in the operations column. Ask me about a task, or use one of the buttons below the chat."
    };
  }
  return {
    message: "I can help with opening accounts, deposits, withdrawals, transfers, balances, account status, demo reset, transaction history, and sandbox limits. Please don’t share PINs or personal information."
  };
}

function appendFinovaiMessage(message, className) {
  const bubble = document.createElement("div");
  bubble.className = `chat-message ${className}`;
  bubble.textContent = message;
  elements.finovaiMessages.append(bubble);
  elements.finovaiMessages.scrollTop = elements.finovaiMessages.scrollHeight;
}

function navigateFromFinovai(targetId) {
  const target = document.getElementById(targetId);
  if (!target) return;
  target.scrollIntoView({ behavior: "smooth", block: "center" });
  const firstControl = target.matches("input, select, button")
    ? target
    : target.querySelector("input, select, button");
  if (firstControl) firstControl.focus({ preventScroll: true });
}

function sendFinovaiMessage(question) {
  const cleanedQuestion = question.trim();
  if (!cleanedQuestion) return;
  appendFinovaiMessage(cleanedQuestion, "user-message");
  const typing = document.createElement("div");
  typing.className = "chat-message assistant-message chat-typing";
  typing.setAttribute("role", "status");
  typing.setAttribute("aria-label", "FinovAI is typing");
  for (let index = 0; index < 3; index += 1) {
    typing.append(document.createElement("span"));
  }
  elements.finovaiMessages.append(typing);
  elements.finovaiMessages.scrollTop = elements.finovaiMessages.scrollHeight;
  const answer = finovaiAnswer(cleanedQuestion);
  window.setTimeout(() => {
    typing.remove();
    appendFinovaiMessage(answer.message, "assistant-message");
    if (answer.target) {
      const action = document.createElement("button");
      action.className = "chat-action";
      action.type = "button";
      action.textContent = answer.label;
      action.addEventListener("click", () => navigateFromFinovai(answer.target));
      elements.finovaiMessages.append(action);
    }
    elements.finovaiMessages.scrollTop = elements.finovaiMessages.scrollHeight;
  }, 450);
}

function formatMoney(cents) {
  const total = BigInt(cents);
  return `₹${new Intl.NumberFormat("en-IN").format(total / 100n)}.${String(total % 100n).padStart(2, "0")}`;
}

function parseAmount(value) {
  const match = /^(\d+)(?:\.(\d{1,2}))?$/.exec(String(value).trim());
  if (!match) return null;
  const dollars = Number(match[1]);
  const cents = Number((match[2] || "").padEnd(2, "0"));
  const amount = dollars * 100 + cents;
  return Number.isSafeInteger(amount) ? amount : null;
}

function nextId(transactions) {
  const maximum = transactions.reduce((max, transaction) => Math.max(max, transaction.id), 0);
  return maximum >= MAX_ID ? null : maximum + 1;
}

function referenceFor(id) {
  return `TXN-${String(id).padStart(6, "0")}`;
}

function timestampDaysAgo(days) {
  const date = new Date(Date.now() - days * 86400000);
  date.setUTCHours(12, 0, 0, 0);
  return date.toISOString().replace(/\.\d{3}Z$/, "Z");
}

function toHex(bytes) {
  return Array.from(bytes, byte => byte.toString(16).padStart(2, "0")).join("");
}

function randomHex(length) {
  const bytes = crypto.getRandomValues(new Uint8Array(length));
  return toHex(bytes);
}

function hexToBytes(hex) {
  return Uint8Array.from(hex.match(/.{2}/g).map(byte => parseInt(byte, 16)));
}

async function sha256Hex(bytes) {
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return toHex(new Uint8Array(digest));
}

async function hashAccountPin(pin, pinSalt) {
  const salt = hexToBytes(pinSalt);
  const pinBytes = new TextEncoder().encode(pin);
  const input = new Uint8Array(salt.length + pinBytes.length);
  input.set(salt);
  input.set(pinBytes, salt.length);
  return sha256Hex(input);
}

async function verifyTellerPin(enteredPin) {
  const input = new TextEncoder().encode(`${TELLER_PIN_SALT}:${enteredPin}`);
  return (await sha256Hex(input)) === TELLER_PIN_HASH;
}

async function makeAccount(number, name, product, routing, status, pin, balanceCents, isDemo) {
  const pinSalt = randomHex(16);
  const pinHash = await hashAccountPin(pin, pinSalt);
  return {
    number, name, product, routing, status, pinSalt, pinHash,
    failedPinAttempts: 0, locked: false, closed: false, balanceCents, is_demo: isDemo
  };
}

function makeTransaction(id, reference, timestamp, accountNumber, type,
  amountCents, description, status, reason, balanceAfterCents) {
  return {
    id, reference, timestamp, accountNumber, type, amountCents,
    description, status, reason, balanceAfterCents
  };
}

async function demoWorkspace() {
  const accounts = await Promise.all([
    makeAccount(10010001, DEMO_ACCOUNT_NAMES.get(10010001), "Checking", "HARB0001001", "ACTIVE", "1234", DEMO_CHECKING_BALANCE, 1),
    makeAccount(10020002, DEMO_ACCOUNT_NAMES.get(10020002), "Savings", "HARB0002002", "ACTIVE", "2468", DEMO_SAVINGS_BALANCE, 1),
    makeAccount(20030003, DEMO_ACCOUNT_NAMES.get(20030003), "Business Reserve", "HARB0003003", "FROZEN", "9999", DEMO_RESERVE_BALANCE, 1)
  ]);
  const transactions = [
    makeTransaction(1, "TXN-DEMO-001", timestampDaysAgo(4), 10010001, "DEPOSIT", DEMO_CHECKING_BALANCE - 65000, "Opening checking balance", "COMPLETED", "", DEMO_CHECKING_BALANCE - 65000),
    makeTransaction(2, "TXN-DEMO-002", timestampDaysAgo(3), 10010001, "DEPOSIT", 100000, "Monthly deposit", "COMPLETED", "", DEMO_CHECKING_BALANCE + 35000),
    makeTransaction(3, "TXN-DEMO-003", timestampDaysAgo(4), 10020002, "DEPOSIT", DEMO_SAVINGS_BALANCE, "Opening savings balance", "COMPLETED", "", DEMO_SAVINGS_BALANCE),
    makeTransaction(4, "TXN-DEMO-004", timestampDaysAgo(3), 20030003, "DEPOSIT", DEMO_RESERVE_BALANCE + 200000, "Operating reserve funding", "COMPLETED", "", DEMO_RESERVE_BALANCE + 200000),
    makeTransaction(5, "TXN-DEMO-005", timestampDaysAgo(2), 10010001, "WITHDRAWAL", 25000, "Utility payment", "COMPLETED", "", DEMO_CHECKING_BALANCE + 10000),
    makeTransaction(6, "TXN-DEMO-006", timestampDaysAgo(2), 20030003, "WITHDRAWAL", 200000, "Supplier payment", "COMPLETED", "", DEMO_RESERVE_BALANCE),
    makeTransaction(7, "TXN-DEMO-007", timestampDaysAgo(1), 10010001, "TRANSFER_OUT", 10000, "Transfer to 10020002", "COMPLETED", "", DEMO_CHECKING_BALANCE),
    makeTransaction(8, "TXN-DEMO-007", timestampDaysAgo(1), 10020002, "TRANSFER_IN", 10000, "Transfer from 10010001", "COMPLETED", "", DEMO_SAVINGS_BALANCE + 10000),
    makeTransaction(9, "TXN-DEMO-008", timestampDaysAgo(1), 10020002, "DEPOSIT", 20000, "Interest credit", "COMPLETED", "", DEMO_SAVINGS_BALANCE + 30000),
    makeTransaction(10, "TXN-DEMO-009", timestampDaysAgo(0), 10020002, "WITHDRAWAL", 30000, "Cash withdrawal", "COMPLETED", "", DEMO_SAVINGS_BALANCE)
  ];
  return { accounts, transactions };
}

function validState(value) {
  return value !== null && typeof value === "object" &&
    Array.isArray(value.accounts) && Array.isArray(value.transactions) &&
    value.accounts.length <= MAX_ACCOUNTS &&
    value.transactions.length <= MAX_TRANSACTIONS &&
    value.accounts.every(account =>
      Number.isSafeInteger(account.number) && account.number > 0 &&
      typeof account.name === "string" && account.name.trim().length > 0 &&
      ["Savings", "Checking", "Business Reserve"].includes(account.product) &&
      typeof account.routing === "string" &&
      (account.is_demo === 0 || account.is_demo === 1) &&
      ["ACTIVE", "FROZEN", "CLOSED"].includes(account.status) &&
      /^[0-9a-f]{32}$/.test(account.pinSalt) &&
      /^[0-9a-f]{64}$/.test(account.pinHash) &&
      Number.isInteger(account.failedPinAttempts) && account.failedPinAttempts >= 0 &&
      account.failedPinAttempts <= 3 && typeof account.locked === "boolean" &&
      typeof account.closed === "boolean" &&
      Number.isSafeInteger(account.balanceCents) && account.balanceCents >= 0
    ) &&
    value.transactions.every(transaction =>
      Number.isSafeInteger(transaction.id) && transaction.id > 0 &&
      typeof transaction.reference === "string" &&
      typeof transaction.timestamp === "string" &&
      Number.isSafeInteger(transaction.accountNumber) &&
      transaction.accountNumber > 0 &&
      typeof transaction.type === "string" &&
      Number.isSafeInteger(transaction.amountCents) && transaction.amountCents >= 0 &&
      typeof transaction.description === "string" &&
      ["COMPLETED", "DECLINED"].includes(transaction.status) &&
      typeof transaction.reason === "string" &&
      Number.isSafeInteger(transaction.balanceAfterCents) &&
      transaction.balanceAfterCents >= 0
    );
}

async function loadWorkspace() {
  try {
    const saved = localStorage.getItem(STORAGE_KEY);
    if (saved === null) {
      state = await demoWorkspace();
      if (!persist(state)) storageReady = false;
      return;
    }
    const parsed = JSON.parse(saved);
    if (!validState(parsed)) throw new Error("Saved sandbox data has an unexpected format.");
    state = parsed;
    const seedAccounts = new Set([10010001, 10020002, 20030003]);
    const isUnmodifiedDemoSeed = state.accounts.length === 3 &&
      state.transactions.length === 10 &&
      state.accounts.every(account => account.is_demo === 1 && seedAccounts.has(account.number)) &&
      state.transactions.every(transaction => transaction.reference.startsWith("TXN-DEMO-"));
    if (isUnmodifiedDemoSeed) {
      state = await demoWorkspace();
      if (!persist(state)) {
        showNotice("Updated demo balances are shown but could not be saved in this browser.", "error");
      }
      return;
    }
    let updatedDemoNames = false;
    for (const account of state.accounts) {
      const currentName = DEMO_ACCOUNT_NAMES.get(account.number);
      if (account.is_demo === 1 && currentName && account.name !== currentName) {
        account.name = currentName;
        updatedDemoNames = true;
      }
    }
    if (updatedDemoNames) {
      try {
        localStorage.setItem(STORAGE_KEY, JSON.stringify(state));
      } catch (error) {
        showNotice(`Demo account names were updated for this view but could not be saved: ${error.message}`, "error");
      }
    }
  } catch (error) {
    storageReady = false;
    state = { accounts: [], transactions: [] };
    showNotice(`Saved records could not be read and were not overwritten. ${error.message}`, "error");
  }
}

function persist(nextState) {
  try {
    localStorage.setItem(STORAGE_KEY, JSON.stringify(nextState));
    state = nextState;
    storageReady = true;
    return true;
  } catch (error) {
    showNotice(`Changes were not saved in this browser: ${error.message}`, "error");
    return false;
  }
}

function accountByNumber(number, source = state.accounts) {
  return source.find(account => account.number === Number(number) && !account.closed) || null;
}

function appendTransaction(source, account, details) {
  if (source.transactions.length >= MAX_TRANSACTIONS) {
    showNotice("The transaction ledger is full.", "error");
    return null;
  }
  const id = nextId(source.transactions);
  if (id === null) {
    showNotice("No more ledger IDs are available.", "error");
    return null;
  }
  const transaction = makeTransaction(
    id,
    details.reference || referenceFor(id),
    new Date().toISOString().replace(/\.\d{3}Z$/, "Z"),
    account.number,
    details.type,
    details.amountCents,
    details.description,
    details.status,
    details.reason,
    account.balanceCents
  );
  source.transactions.push(transaction);
  return transaction;
}

function decline(account, type, amountCents, description, reason, workingState = state) {
  const next = structuredClone(workingState);
  const target = accountByNumber(account.number, next.accounts);
  if (!target || !appendTransaction(next, target, {
    type, amountCents: Math.max(0, amountCents || 0), description,
    status: "DECLINED", reason
  })) return false;
  if (persist(next)) {
    showNotice(`Declined: ${reason}`, "error");
    render();
    return true;
  }
  return false;
}

function recordOpeningDecline(accountNumber, reason) {
  const next = structuredClone(state);
  if (!appendTransaction(next, { number: accountNumber, balanceCents: 0 }, {
    type: "ACCOUNT_OPENING",
    amountCents: 0,
    description: "Unverified account opening",
    status: "DECLINED",
    reason
  })) return false;
  if (!persist(next)) return false;
  showNotice(`Account opening rejected: ${reason}.`, "error");
  render();
  return true;
}

async function verifyPin(account, enteredPin, type, description, amountCents = 0) {
  if (account.locked || account.failedPinAttempts >= 3) {
    decline(account, type, amountCents, description, "Account locked after 3 failed PIN attempts");
    return null;
  }
  if (!/^[0-9]{4}$/.test(enteredPin) ||
      (await hashAccountPin(enteredPin, account.pinSalt)) !== account.pinHash) {
    const next = structuredClone(state);
    const target = accountByNumber(account.number, next.accounts);
    target.failedPinAttempts += 1;
    if (target.failedPinAttempts >= 3) target.locked = true;
    const reason = target.locked
      ? "Invalid PIN; account locked after 3 failed attempts"
      : `Invalid PIN (${target.failedPinAttempts} of 3 attempts)`;
    if (appendTransaction(next, target, {
      type, amountCents: Math.max(0, amountCents || 0), description,
      status: "DECLINED", reason
    }) && persist(next)) {
      showNotice(reason, "error");
      render();
    }
    return null;
  }
  const next = structuredClone(state);
  const target = accountByNumber(account.number, next.accounts);
  target.failedPinAttempts = 0;
  return next;
}

function utcToday() {
  return new Date().toISOString().slice(0, 10);
}

function withdrawnToday(accountNumber, source = state) {
  return source.transactions.reduce((total, transaction) => {
    if (transaction.accountNumber === accountNumber &&
        transaction.status === "COMPLETED" &&
        ["WITHDRAWAL", "TRANSFER_OUT"].includes(transaction.type) &&
        transaction.timestamp.slice(0, 10) === utcToday()) {
      return total + transaction.amountCents;
    }
    return total;
  }, 0);
}

function transactionFailure(amount, account, isWithdrawal, source = state) {
  if (!Number.isSafeInteger(amount) || amount < MIN_CENTS) return "Minimum transaction is ₹1.00";
  if (amount > MAX_TRANSACTION_CENTS) return "Maximum transaction is ₹10,000.00";
  if (isWithdrawal && account.status === "FROZEN") return "Account is frozen";
  if (isWithdrawal && amount > account.balanceCents) return "Insufficient available balance";
  if (isWithdrawal && amount > DAILY_WITHDRAWAL_CENTS - withdrawnToday(account.number, source)) {
    return "Daily withdrawal limit of ₹5,000.00 exceeded";
  }
  if (!isWithdrawal && amount > MAX_BALANCE_CENTS - account.balanceCents) {
    return "Maximum supported balance exceeded";
  }
  return "";
}

function renderAccounts() {
  elements.accountsBody.replaceChildren();
  for (const account of state.accounts) {
    const row = document.createElement("tr");
    const numberCell = document.createElement("td");
    numberCell.dataset.label = "Account";
    numberCell.className = "account-number";
    numberCell.textContent = `#${account.number}`;
    const holderCell = document.createElement("td");
    holderCell.dataset.label = "Holder / product";
    const holder = document.createElement("span");
    holder.className = "account-holder";
    holder.textContent = account.name;
    const product = document.createElement("span");
    product.className = "timestamp";
    product.textContent = account.product;
    holderCell.append(holder, document.createElement("br"), product);
    const routingCell = document.createElement("td");
    routingCell.dataset.label = "Routing";
    routingCell.className = "timestamp";
    routingCell.textContent = account.routing;
    const statusCell = document.createElement("td");
    statusCell.dataset.label = "Status";
    const status = document.createElement("span");
    status.className = `status-pill ${account.status.toLowerCase()}`;
    status.textContent = account.status;
    statusCell.append(status);
    const verification = document.createElement("span");
    verification.className = `status-pill ${account.is_demo === 1 ? "demo" : "verified"}`;
    verification.textContent = account.is_demo === 1 ? "SANDBOX / DEMO" : "VERIFIED";
    if (account.locked) {
      const locked = document.createElement("span");
      locked.className = "status-pill locked";
      locked.textContent = "LOCKED";
      statusCell.append(locked);
    }
    const verificationCell = document.createElement("td");
    verificationCell.dataset.label = "Verification";
    verificationCell.append(verification);
    const balanceCell = document.createElement("td");
    balanceCell.dataset.label = "Available balance";
    balanceCell.className = "amount-cell";
    balanceCell.textContent = formatMoney(account.balanceCents);
    const actionCell = document.createElement("td");
    actionCell.dataset.label = "Action";
    const balanceButton = document.createElement("button");
    balanceButton.className = "row-action";
    balanceButton.type = "button";
    balanceButton.dataset.balanceAccount = String(account.number);
    balanceButton.textContent = "Balance";
    actionCell.append(balanceButton);
    row.append(numberCell, holderCell, routingCell, statusCell, verificationCell, balanceCell, actionCell);
    elements.accountsBody.append(row);
  }
  elements.accountsEmpty.hidden = state.accounts.length > 0;
}

function filteredTransactions() {
  const account = elements.filterAccount.value;
  const type = elements.filterType.value;
  const status = elements.filterStatus.value;
  const query = elements.filterSearch.value.trim().toLowerCase();
  return state.transactions.filter(transaction => {
    const searchable = [
      transaction.reference, transaction.accountNumber, transaction.type,
      transaction.description, transaction.reason, transaction.status
    ].join(" ").toLowerCase();
    return (!account || String(transaction.accountNumber) === account) &&
      (!type || transaction.type === type) &&
      (!status || transaction.status === status) &&
      (!query || searchable.includes(query));
  }).slice().reverse();
}

function verificationLabel(transaction) {
  if (transaction.type === "ACCOUNT_OPENING" && transaction.status === "DECLINED") {
    return "OPENING NOT VERIFIED";
  }
  const account = state.accounts.find(item => item.number === transaction.accountNumber);
  if (!account) return "ACCOUNT NOT FOUND";
  return account.is_demo === 1 ? "SANDBOX / DEMO" : "VERIFIED";
}

function renderTransactions() {
  const rows = filteredTransactions();
  elements.transactionsBody.replaceChildren();
  for (const transaction of rows) {
    const row = document.createElement("tr");
    const referenceCell = document.createElement("td");
    referenceCell.dataset.label = "Reference / type";
    const reference = document.createElement("span");
    reference.className = "reference";
    const typeLabel = document.createElement("span");
    typeLabel.className = "type-label";
    referenceCell.append(reference, document.createElement("br"), typeLabel);
    const accountCell = document.createElement("td");
    accountCell.dataset.label = "Account";
    const accountNumber = document.createElement("span");
    accountNumber.className = "account-number";
    const verificationBadge = document.createElement("span");
    verificationBadge.className = "status-pill verification-badge";
    accountCell.append(accountNumber, document.createElement("br"), verificationBadge);
    const dateCell = document.createElement("td");
    dateCell.dataset.label = "Timestamp";
    dateCell.className = "timestamp";
    const descriptionCell = document.createElement("td");
    descriptionCell.dataset.label = "Description";
    const description = document.createElement("span");
    description.className = "description";
    const declinedText = document.createElement("span");
    declinedText.className = "declined-text";
    descriptionCell.append(description, document.createElement("br"), declinedText);
    const statusCell = document.createElement("td");
    statusCell.dataset.label = "Status";
    const status = document.createElement("span");
    status.className = "status-pill";
    statusCell.append(status);
    const amountCell = document.createElement("td");
    amountCell.dataset.label = "Amount";
    amountCell.className = "amount-cell";
    const balanceCell = document.createElement("td");
    balanceCell.dataset.label = "Balance after";
    balanceCell.className = "amount-cell";
    reference.textContent = transaction.reference;
    typeLabel.textContent = transaction.type;
    accountNumber.textContent = `#${transaction.accountNumber}`;
    verificationBadge.textContent = verificationLabel(transaction);
    verificationBadge.classList.add(
      verificationBadge.textContent === "SANDBOX / DEMO" ? "demo" :
        verificationBadge.textContent === "VERIFIED" ? "verified" : "pending"
    );
    const date = new Date(transaction.timestamp);
    dateCell.textContent = Number.isNaN(date.getTime())
      ? transaction.timestamp
      : date.toISOString().replace("T", " ").replace(".000Z", " UTC").replace(/Z$/, " UTC");
    description.textContent = transaction.description || "—";
    declinedText.textContent = transaction.reason
      ? `Reason: ${transaction.reason}` : "";
    status.textContent = transaction.status;
    if (transaction.status === "DECLINED") status.classList.add("frozen");
    amountCell.textContent = formatMoney(transaction.amountCents);
    amountCell.classList.toggle("money-negative",
      ["WITHDRAWAL", "TRANSFER_OUT"].includes(transaction.type));
    amountCell.classList.toggle("money-positive",
      ["DEPOSIT", "TRANSFER_IN"].includes(transaction.type));
    balanceCell.textContent = formatMoney(transaction.balanceAfterCents);
    row.append(referenceCell, accountCell, dateCell, descriptionCell, statusCell, amountCell, balanceCell);
    elements.transactionsBody.append(row);
  }
  elements.transactionsEmpty.hidden = rows.length > 0;
  elements.ledgerCount.textContent = `Showing ${rows.length} of ${state.transactions.length} ledger entries`;
}

function updateSelect(select, emptyLabel, accounts, selectedValue = "") {
  select.replaceChildren(new Option(emptyLabel, ""));
  for (const account of accounts) {
    const option = new Option(
      `#${account.number} · ${account.name} · ${account.status}`,
      String(account.number)
    );
    select.add(option);
  }
  if (selectedValue && accounts.some(account => account.number === Number(selectedValue))) {
    select.value = selectedValue;
  }
}

function render() {
  const openAccounts = state.accounts.filter(account => !account.closed);
  const selected = {
    money: elements.moneyAccount.value,
    from: elements.transferFrom.value,
    to: elements.transferTo.value,
    status: elements.statusAccount.value,
    balance: elements.balanceAccount.value,
    filter: elements.filterAccount.value
  };
  const total = state.accounts.reduce((sum, account) =>
    account.closed ? sum : sum + BigInt(account.balanceCents), 0n);
  elements.accountCount.textContent = String(openAccounts.length);
  elements.accountCountBadge.textContent = `${openAccounts.length} ${openAccounts.length === 1 ? "account" : "accounts"}`;
  elements.combinedBalance.textContent = formatMoney(total);
  elements.transactionCount.textContent = String(state.transactions.length);
  renderAccounts();
  renderTransactions();
  updateSelect(elements.moneyAccount, "Select an account", openAccounts, selected.money);
  updateSelect(elements.transferFrom, "Select sender", openAccounts, selected.from);
  updateSelect(elements.transferTo, "Select recipient", openAccounts, selected.to);
  updateSelect(elements.statusAccount, "Select an account", openAccounts, selected.status);
  updateSelect(elements.balanceAccount, "Select an account", openAccounts, selected.balance);
  updateSelect(elements.filterAccount, "All accounts", state.accounts, selected.filter);

  for (const control of [
    elements.holderName, elements.accountProduct, elements.tellerPin, elements.kycReference,
    elements.verificationConfirmed, elements.accountPin, elements.accountPinConfirmation,
    elements.openingDeposit,
    elements.moneyAccount, elements.moneyAmount, elements.moneyNote, elements.moneyPin,
    elements.transferFrom, elements.transferTo, elements.transferAmount, elements.transferNote,
    elements.transferPin, elements.statusAccount, elements.statusPin, elements.balanceAccount
  ]) control.disabled = !storageReady;
  for (const button of [
    elements.createForm.querySelector("button"), elements.depositButton, elements.withdrawButton,
    elements.transferForm.querySelector("button"), elements.toggleStatus, elements.closeAccount,
    elements.balanceForm.querySelector("button")
  ]) button.disabled = !storageReady;
}

function saveDecline(account, type, amount, description, reason, workingState = state) {
  if (!decline(account, type, amount, description, reason, workingState)) return false;
  return true;
}

async function submitMoney(type) {
  if (!storageReady) return;
  const account = accountByNumber(elements.moneyAccount.value);
  if (!account) {
    showNotice("Select an open account.", "error");
    return;
  }
  const amount = parseAmount(elements.moneyAmount.value);
  const note = elements.moneyNote.value.trim();
  const description = note || (type === "DEPOSIT" ? "Cash deposit" : "Cash withdrawal");
  let working = state;
  if (amount === null) {
    saveDecline(account, type, 0, description,
      "Enter a valid positive amount with at most two decimals");
    return;
  }
  if (type === "WITHDRAWAL") {
    working = await verifyPin(account, elements.moneyPin.value, type, description, amount || 0);
    if (!working) return;
  }
  const workingAccount = accountByNumber(account.number, working.accounts);
  const reason = transactionFailure(amount, workingAccount, type === "WITHDRAWAL", working);
  if (reason) {
    saveDecline(workingAccount, type, amount || 0, description, reason, working);
    return;
  }
  const next = structuredClone(working);
  const target = accountByNumber(account.number, next.accounts);
  target.balanceCents += type === "DEPOSIT" ? amount : -amount;
  if (!appendTransaction(next, target, {
    type, amountCents: amount, description, status: "COMPLETED", reason: ""
  })) return;
  if (persist(next)) {
    elements.moneyForm.reset();
    elements.balanceResult.textContent = "";
    showNotice(`${type === "DEPOSIT" ? "Deposit" : "Withdrawal"} of ${formatMoney(amount)} completed.`, "success");
    render();
  }
}

async function submitTransfer(event) {
  event.preventDefault();
  if (!storageReady) return;
  const sender = accountByNumber(elements.transferFrom.value);
  const receiver = accountByNumber(elements.transferTo.value);
  const amount = parseAmount(elements.transferAmount.value);
  const note = elements.transferNote.value.trim();
  const description = note || "Internal account transfer";
  if (!sender || !receiver) {
    showNotice("Select both an open sending and receiving account.", "error");
    return;
  }
  if (amount === null) {
    saveDecline(sender, "TRANSFER_OUT", 0, description,
      "Enter a valid positive amount with at most two decimals");
    return;
  }
  let working = await verifyPin(sender, elements.transferPin.value, "TRANSFER_OUT",
    description, amount);
  if (!working) return;
  const workingSender = accountByNumber(sender.number, working.accounts);
  const workingReceiver = accountByNumber(receiver.number, working.accounts);
  let reason = "";
  if (sender.number === receiver.number) reason = "Source and destination must differ";
  else if (receiver.status === "FROZEN") reason = "Destination account is frozen";
  else reason = transactionFailure(amount, workingSender, true, working);
  if (!reason && amount > MAX_BALANCE_CENTS - workingReceiver.balanceCents) {
    reason = "Destination maximum supported balance exceeded";
  }
  if (reason) {
    saveDecline(workingSender, "TRANSFER_OUT", amount || 0, description, reason, working);
    return;
  }
  if (working.transactions.length > MAX_TRANSACTIONS - 2) {
    showNotice("The transaction ledger is full.", "error");
    return;
  }
  const referenceId = nextId(working.transactions);
  if (referenceId === null || referenceId >= MAX_ID) {
    showNotice("No more transaction IDs are available.", "error");
    return;
  }
  const reference = referenceFor(referenceId);
  workingSender.balanceCents -= amount;
  workingReceiver.balanceCents += amount;
  if (!appendTransaction(working, workingSender, {
    reference, type: "TRANSFER_OUT", amountCents: amount,
    description: `${description} · to ${workingReceiver.number}`,
    status: "COMPLETED", reason: ""
  }) || !appendTransaction(working, workingReceiver, {
    reference, type: "TRANSFER_IN", amountCents: amount,
    description: `${description} · from ${workingSender.number}`,
    status: "COMPLETED", reason: ""
  })) return;
  if (persist(working)) {
    elements.transferForm.reset();
    showNotice(`Transfer of ${formatMoney(amount)} completed. Reference: ${reference}`, "success");
    render();
  }
}

async function toggleAccountStatus() {
  if (!storageReady) return;
  const account = accountByNumber(elements.statusAccount.value);
  if (!account) {
    showNotice("Select an open account.", "error");
    return;
  }
  let next = await verifyPin(account, elements.statusPin.value, "ACCOUNT_STATUS", "Account status change");
  if (!next) return;
  const target = accountByNumber(account.number, next.accounts);
  const freezing = target.status === "ACTIVE";
  target.status = freezing ? "FROZEN" : "ACTIVE";
  if (!appendTransaction(next, target, {
    type: freezing ? "ACCOUNT_FROZEN" : "ACCOUNT_UNFROZEN",
    amountCents: 0,
    description: `Account ${freezing ? "frozen" : "unfrozen"}`,
    status: "COMPLETED",
    reason: ""
  })) return;
  if (persist(next)) {
    elements.statusPin.value = "";
    showNotice(`Account #${target.number} ${freezing ? "frozen" : "unfrozen"}.`, "success");
    render();
  }
}

async function closeAccount() {
  if (!storageReady) return;
  const account = accountByNumber(elements.statusAccount.value);
  if (!account) {
    showNotice("Select an open account.", "error");
    return;
  }
  const working = await verifyPin(account, elements.statusPin.value, "ACCOUNT_CLOSED", "Account closure");
  if (!working) return;
  const workingAccount = accountByNumber(account.number, working.accounts);
  if (workingAccount.balanceCents !== 0) {
    saveDecline(account, "ACCOUNT_CLOSED", 0, "Account closure",
      "Account must have a zero balance");
    return;
  }
  const next = structuredClone(working);
  const target = accountByNumber(account.number, next.accounts);
  target.closed = true;
  target.status = "CLOSED";
  if (!appendTransaction(next, target, {
    type: "ACCOUNT_CLOSED", amountCents: 0, description: "Account closed",
    status: "COMPLETED", reason: ""
  })) return;
  if (persist(next)) {
    showNotice(`Account #${target.number} closed.`, "success");
    render();
  }
}

async function unlockAccount() {
  if (!storageReady) return;
  const account = accountByNumber(elements.statusAccount.value);
  if (!account) {
    showNotice("Select an open account.", "error");
    return;
  }
  const tellerPin = window.prompt("Teller PIN:");
  if (tellerPin === null || !(await verifyTellerPin(tellerPin))) {
    showNotice("Account unlock denied: incorrect teller PIN.", "error");
    return;
  }
  const next = structuredClone(state);
  const target = accountByNumber(account.number, next.accounts);
  target.locked = false;
  target.failedPinAttempts = 0;
  if (!appendTransaction(next, target, {
    type: "ACCOUNT_UNLOCKED", amountCents: 0,
    description: "Teller-authorized account unlock",
    status: "COMPLETED", reason: ""
  })) return;
  if (persist(next)) {
    elements.statusPin.value = "";
    showNotice(`Account #${target.number} unlocked.`, "success");
    render();
  }
}

async function createAccount(event) {
  event.preventDefault();
  if (!storageReady) return;
  const name = elements.holderName.value.trim();
  const pin = elements.accountPin.value;
  const pinConfirmation = elements.accountPinConfirmation.value;
  const product = elements.accountProduct.value;
  const tellerPin = elements.tellerPin.value;
  const kycReference = elements.kycReference.value.trim();
  if (!name) {
    showNotice("Account holder name is required.", "error");
    return;
  }
  if (new TextEncoder().encode(name).length >= 100) {
    showNotice("Account holder name must be fewer than 100 UTF-8 bytes.", "error");
    return;
  }
  if (!["Savings", "Checking"].includes(product)) {
    showNotice("Choose Savings or Checking.", "error");
    return;
  }
  if (state.accounts.length >= MAX_ACCOUNTS || state.transactions.length >= MAX_TRANSACTIONS) {
    showNotice("Account or ledger capacity has been reached.", "error");
    return;
  }
  const used = new Set(state.accounts.map(account => account.number));
  let number = 10000000;
  while (used.has(number) && number < MAX_ID) number += 1;
  if (used.has(number)) {
    showNotice("No account numbers remain.", "error");
    return;
  }
  if (!(await verifyTellerPin(tellerPin))) {
    tellerFailedAttempts += 1;
    const reason = tellerFailedAttempts >= 3
      ? "Invalid teller authorization PIN; account opening rejected after 3 attempts"
      : `Invalid teller authorization PIN (${tellerFailedAttempts} of 3 attempts)`;
    recordOpeningDecline(number, reason);
    if (tellerFailedAttempts >= 3) tellerFailedAttempts = 0;
    return;
  }
  tellerFailedAttempts = 0;
  if (!/^KYC-[A-Z0-9]{4,16}$/.test(kycReference)) {
    recordOpeningDecline(number, "Missing or invalid verification / ID reference");
    return;
  }
  if (!elements.verificationConfirmed.checked) {
    recordOpeningDecline(number, `Verification confirmation missing for ${kycReference}`);
    return;
  }
  if (!/^[0-9]{4}$/.test(pin)) {
    recordOpeningDecline(number, `New account PIN must be exactly four digits (${kycReference})`);
    return;
  }
  if (pin !== pinConfirmation) {
    recordOpeningDecline(number, `New account PIN confirmation did not match (${kycReference})`);
    return;
  }
  const amount = parseAmount(elements.openingDeposit.value);
  if (amount === null || amount < OPENING_MIN_CENTS || amount > MAX_TRANSACTION_CENTS) {
    recordOpeningDecline(number, `Opening deposit outside permitted range (${kycReference})`);
    return;
  }
  const next = structuredClone(state);
  const account = await makeAccount(number, name, product,
    `HARB${String(number % 10000000).padStart(7, "0")}`, "ACTIVE", pin, amount, 0);
  next.accounts.push(account);
  if (!appendTransaction(next, account, {
    type: "DEPOSIT", amountCents: amount,
    description: `Verified opening ${kycReference}`,
    status: "COMPLETED", reason: ""
  })) return;
  if (persist(next)) {
    elements.createForm.reset();
    elements.balanceResult.textContent = "";
    showNotice(`Verified account #${number} created with ${formatMoney(amount)}.`, "success");
    render();
  }
}

function csvCell(value) {
  let text = String(value);
  if (/^[\s]*[=+\-@]/.test(text)) text = `'${text}`;
  return `"${text.replaceAll('"', '""')}"`;
}

function downloadStatement() {
  const headers = [
    "Reference ID", "Timestamp (UTC)", "Account Number", "Type", "Amount",
    "Account Verification", "Description", "Status", "Decline Reason", "Balance After"
  ];
  const rows = filteredTransactions().map(transaction => [
    transaction.reference, transaction.timestamp, transaction.accountNumber,
    transaction.type, formatMoney(transaction.amountCents),
    verificationLabel(transaction),
    transaction.description, transaction.status, transaction.reason,
    formatMoney(transaction.balanceAfterCents)
  ]);
  const csv = [headers, ...rows].map(row => row.map(csvCell).join(",")).join("\r\n");
  const blob = new Blob(["\uFEFF", csv], { type: "text/csv;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = "finova-bank-statement.csv";
  document.body.append(link);
  link.click();
  link.remove();
  URL.revokeObjectURL(url);
}

async function resetToDemo(message) {
  if (!window.confirm("Replace this browser's sandbox records with the three demo accounts?")) {
    return;
  }
  const tellerPin = window.prompt("Teller PIN:");
  if (tellerPin === null || !(await verifyTellerPin(tellerPin))) {
    showNotice("Demo reset denied: incorrect teller PIN.", "error");
    return;
  }
  const next = await demoWorkspace();
  if (persist(next)) {
    elements.balanceResult.textContent = "";
    elements.filterSearch.value = "";
    elements.filterAccount.value = "";
    elements.filterType.value = "";
    elements.filterStatus.value = "";
    showNotice(message, "success");
    render();
  }
}

elements.createForm.addEventListener("submit", createAccount);
elements.depositButton.addEventListener("click", () => submitMoney("DEPOSIT"));
elements.withdrawButton.addEventListener("click", () => submitMoney("WITHDRAWAL"));
elements.moneyForm.addEventListener("submit", event => {
  event.preventDefault();
  submitMoney("DEPOSIT");
});
elements.transferForm.addEventListener("submit", submitTransfer);
elements.toggleStatus.addEventListener("click", toggleAccountStatus);
elements.closeAccount.addEventListener("click", closeAccount);
elements.unlockAccount.addEventListener("click", unlockAccount);
elements.balanceForm.addEventListener("submit", event => {
  event.preventDefault();
  const account = accountByNumber(elements.balanceAccount.value);
  if (!account) {
    showNotice("Select an open account to check its balance.", "error");
    return;
  }
  elements.balanceResult.textContent =
    `Account #${account.number} (${account.status}): ${formatMoney(account.balanceCents)}`;
});
elements.accountsBody.addEventListener("click", event => {
  const button = event.target.closest("[data-balance-account]");
  if (!button) return;
  const account = accountByNumber(button.dataset.balanceAccount);
  if (account) {
    elements.balanceAccount.value = String(account.number);
    elements.balanceResult.textContent =
      `Account #${account.number} (${account.status}): ${formatMoney(account.balanceCents)}`;
  }
});
for (const filter of [
  elements.filterSearch, elements.filterAccount, elements.filterType, elements.filterStatus
]) filter.addEventListener("input", renderTransactions);
elements.downloadCsv.addEventListener("click", downloadStatement);
function setFinovaiOpen(isOpen) {
  window.clearTimeout(finovaiCloseTimer);
  elements.finovaiPanel.classList.remove("chat-closing");
  elements.finovaiToggle.setAttribute("aria-expanded", String(isOpen));
  if (isOpen) {
    elements.finovaiPanel.hidden = false;
    elements.finovaiPanel.setAttribute("aria-hidden", "false");
    elements.finovaiInput.focus();
    return;
  }
  elements.finovaiPanel.setAttribute("aria-hidden", "true");
  elements.finovaiPanel.classList.add("chat-closing");
  finovaiCloseTimer = window.setTimeout(() => {
    elements.finovaiPanel.hidden = true;
    elements.finovaiPanel.classList.remove("chat-closing");
  }, 170);
}

elements.finovaiToggle.addEventListener("click", () => {
  setFinovaiOpen(elements.finovaiToggle.getAttribute("aria-expanded") !== "true");
});
elements.finovaiClose.addEventListener("click", () => {
  setFinovaiOpen(false);
  elements.finovaiToggle.focus();
});
elements.finovaiPanel.addEventListener("keydown", event => {
  if (event.key === "Escape") elements.finovaiClose.click();
});
elements.finovaiForm.addEventListener("submit", event => {
  event.preventDefault();
  sendFinovaiMessage(elements.finovaiInput.value);
  elements.finovaiInput.value = "";
  elements.finovaiInput.focus();
});
for (const suggestion of document.querySelectorAll(".chat-suggestions button")) {
  suggestion.addEventListener("click", () => {
    sendFinovaiMessage(suggestion.textContent);
    elements.finovaiInput.focus();
  });
}
elements.loadDemo.addEventListener("click", () =>
  resetToDemo("Demo accounts loaded. Use the displayed PINs to try protected operations."));
elements.resetWorkspace.addEventListener("click", () =>
  resetToDemo("Workspace reset to the original demo accounts."));

loadWorkspace().then(() => render());
