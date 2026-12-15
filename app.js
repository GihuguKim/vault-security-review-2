// ============================================================================
// CONTRACT 1: Asynchronous IndexedDB Persistence Engine
// Database: HardenedVaultDB | Version: 1
// Object Stores: 'entries' (keyPath: 'index'), 'meta' (keyPath: 'key')
// ============================================================================

const DB_NAME = 'HardenedVaultDB';
const DB_VERSION = 1;

function openVaultDB() {
  return new Promise((resolve, reject) => {
    if (!window.indexedDB) {
      return reject(new Error('FATAL: IndexedDB API not supported in this runtime host.'));
    }

    const request = window.indexedDB.open(DB_NAME, DB_VERSION);

    request.onupgradeneeded = (event) => {
      const db = event.target.result;

      if (!db.objectStoreNames.contains('entries')) {
        db.createObjectStore('entries', { keyPath: 'index' });
      }

      if (!db.objectStoreNames.contains('meta')) {
        db.createObjectStore('meta', { keyPath: 'key' });
      }
    };

    request.onsuccess = (event) => {
      resolve(event.target.result);
    };

    request.onerror = (event) => {
      reject(new Error(`IndexedDB Open Failure: ${event.target.error?.message || 'Unknown Error'}`));
    };

    request.onblocked = () => {
      console.warn('WARN: IndexedDB upgrade blocked by an open concurrent session.');
    };
  });
}

async function putRecord(storeName, record) {
  const db = await openVaultDB();

  return new Promise((resolve, reject) => {
    const transaction = db.transaction([storeName], 'readwrite');
    const store = transaction.objectStore(storeName);
    const request = store.put(record);

    request.onsuccess = () => resolve(record);
    request.onerror = (event) => {
      reject(new Error(`Failed to write to store "${storeName}": ${event.target.error?.message}`));
    };

    transaction.oncomplete = () => db.close();
    transaction.onerror = () => db.close();
  });
}

async function getRecord(storeName, key) {
  const db = await openVaultDB();

  return new Promise((resolve, reject) => {
    const transaction = db.transaction([storeName], 'readonly');
    const store = transaction.objectStore(storeName);
    const request = store.get(key);

    request.onsuccess = (event) => resolve(event.target.result ?? null);
    request.onerror = (event) => {
      reject(new Error(`Failed to read key "${key}" from "${storeName}": ${event.target.error?.message}`));
    };

    transaction.oncomplete = () => db.close();
    transaction.onerror = () => db.close();
  });
}

async function getAllEntries() {
  const db = await openVaultDB();

  return new Promise((resolve, reject) => {
    const transaction = db.transaction(['entries'], 'readonly');
    const store = transaction.objectStore('entries');
    const request = store.getAll();

    request.onsuccess = (event) => {
      const records = event.target.result || [];
      records.sort((a, b) => a.index - b.index);
      resolve(records);
    };

    request.onerror = (event) => {
      reject(new Error(`Failed to retrieve ledger entries: ${event.target.error?.message}`));
    };

    transaction.oncomplete = () => db.close();
    transaction.onerror = () => db.close();
  });
}

// ============================================================================
// CONTRACT 2: Cryptographic Hash Chaining & Chain Integrity Verification
// ============================================================================

const GENESIS_HASH = '0'.repeat(64);

async function sha256Hex(message) {
  if (!window.crypto?.subtle) {
    throw new Error('Web Crypto subtle API unavailable. Serve over HTTPS or localhost.');
  }

  const encoder = new TextEncoder();
  const data = encoder.encode(String(message));
  const hashBuffer = await window.crypto.subtle.digest('SHA-256', data);
  const bytes = new Uint8Array(hashBuffer);

  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

async function canonicalEntryHash({ index, timestamp, actor, payload, prevHash }) {
  const canonicalString = JSON.stringify({
    index: Number(index),
    timestamp: Number(timestamp),
    actor: String(actor),
    payload: String(payload),
    prevHash: String(prevHash),
  });

  return sha256Hex(canonicalString);
}

async function appendLedgerEntry(actor, payload) {
  const existingEntries = await getAllEntries();
  const nextIndex = existingEntries.length;
  const prevHash = nextIndex === 0 ? GENESIS_HASH : existingEntries[nextIndex - 1].hash;
  const timestamp = Date.now();

  const hash = await canonicalEntryHash({
    index: nextIndex,
    timestamp,
    actor,
    payload,
    prevHash,
  });

  const entryRecord = {
    index: nextIndex,
    timestamp,
    actor,
    payload,
    prevHash,
    hash,
  };

  await putRecord('entries', entryRecord);
  return entryRecord;
}

async function verifyLedgerIntegrity(entries) {
  if (!Array.isArray(entries) || entries.length === 0) {
    return { valid: true, brokenIndex: null, reason: 'Ledger is empty or uninitialized.' };
  }

  for (let i = 0; i < entries.length; i++) {
    const current = entries[i];

    if (current.index !== i) {
      return {
        valid: false,
        brokenIndex: i,
        reason: `Index mismatch at entry position ${i}. Record reports index ${current.index}.`,
      };
    }

    const expectedPrevHash = i === 0 ? GENESIS_HASH : entries[i - 1].hash;
    if (current.prevHash !== expectedPrevHash) {
      return {
        valid: false,
        brokenIndex: i,
        reason: `Hash pointer broken at block ${i}. Expected prevHash "${expectedPrevHash}", found "${current.prevHash}".`,
      };
    }

    const recomputedHash = await canonicalEntryHash({
      index: current.index,
      timestamp: current.timestamp,
      actor: current.actor,
      payload: current.payload,
      prevHash: current.prevHash,
    });

    if (current.hash !== recomputedHash) {
      return {
        valid: false,
        brokenIndex: i,
        reason: `Payload tamper detected at block ${i}. Recomputed hash "${recomputedHash}" contradicts recorded hash "${current.hash}".`,
      };
    }
  }

  return {
    valid: true,
    brokenIndex: null,
    reason: 'Cryptographic chain intact. All block digests validated.',
  };
}

// ============================================================================
// CONTRACT 3: Salted PIN Authentication Engine & Lockout Protection
// ============================================================================

const AUTH_META_KEY = 'auth';
const MAX_FAILED_ATTEMPTS = 3;
const LOCKOUT_DURATION_MS = 30 * 1000;

function generateSaltHex(byteLength = 16) {
  const randomBytes = new Uint8Array(byteLength);
  window.crypto.getRandomValues(randomBytes);
  return Array.from(randomBytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

async function setupVaultPin(pin) {
  if (typeof pin !== 'string' || pin.trim().length < 4) {
    throw new Error('PIN constraint violation: Minimum 4 characters required.');
  }

  const salt = generateSaltHex(16);
  const pinHash = await sha256Hex(`${salt}:${pin}`);

  await putRecord('meta', {
    key: AUTH_META_KEY,
    salt,
    pinHash,
    failedAttempts: 0,
    lockUntil: 0,
  });

  return true;
}

async function verifyVaultPin(pin) {
  const auth = await getRecord('meta', AUTH_META_KEY);

  if (!auth) {
    return {
      success: false,
      locked: false,
      remainingMs: 0,
      message: 'Vault PIN uninitialized. Setup required.',
    };
  }

  const now = Date.now();

  if (now < auth.lockUntil) {
    const remainingMs = auth.lockUntil - now;
    return {
      success: false,
      locked: true,
      remainingMs,
      message: `Vault locked due to repeated failures. Retry permitted in ${Math.ceil(remainingMs / 1000)}s.`,
    };
  }

  const candidateHash = await sha256Hex(`${auth.salt}:${pin}`);

  if (candidateHash === auth.pinHash) {
    auth.failedAttempts = 0;
    auth.lockUntil = 0;
    await putRecord('meta', auth);

    return {
      success: true,
      locked: false,
      remainingMs: 0,
      message: 'Authentication successful. Access granted.',
    };
  }

  auth.failedAttempts += 1;
  const locked = auth.failedAttempts >= MAX_FAILED_ATTEMPTS;
  const remainingMs = locked ? LOCKOUT_DURATION_MS : 0;

  if (locked) {
    auth.lockUntil = now + LOCKOUT_DURATION_MS;
  }

  await putRecord('meta', auth);

  return {
    success: false,
    locked,
    remainingMs,
    message: locked
      ? 'Maximum attempts exceeded. Vault locked for 30 seconds.'
      : `Authentication failed. Attempt ${auth.failedAttempts} of ${MAX_FAILED_ATTEMPTS}.`,
  };
}

// ============================================================================
// CONTRACT 4: Output Sanitization & DOM Rendering Engine
// ============================================================================

function escapeHTML(value) {
  if (value === null || value === undefined) return '';

  return String(value)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function renderLedger(entries, tbodyEl, integrityReport) {
  if (!tbodyEl) return;

  tbodyEl.replaceChildren();

  if (!Array.isArray(entries) || entries.length === 0) {
    const emptyRow = document.createElement('tr');
    const emptyCell = document.createElement('td');
    emptyCell.colSpan = 5;
    emptyCell.style.textAlign = 'center';
    emptyCell.style.padding = '16px';
    emptyCell.textContent = 'No ledger entries registered. Vault ledger is blank.';
    emptyRow.appendChild(emptyCell);
    tbodyEl.appendChild(emptyRow);
    return;
  }

  entries.forEach((entry, idx) => {
    const tr = document.createElement('tr');

    const isCompromised =
      !integrityReport.valid &&
      integrityReport.brokenIndex !== null &&
      idx >= integrityReport.brokenIndex;

    if (isCompromised) {
      tr.style.backgroundColor = '#FEF2F2';
      tr.style.color = '#991B1B';
    }

    const tdIndex = document.createElement('td');
    tdIndex.textContent = String(entry.index);
    tr.appendChild(tdIndex);

    const tdTime = document.createElement('td');
    tdTime.textContent = new Date(entry.timestamp).toISOString();
    tr.appendChild(tdTime);

    const tdActor = document.createElement('td');
    tdActor.textContent = entry.actor;
    tr.appendChild(tdActor);

    const tdPayload = document.createElement('td');
    tdPayload.textContent = escapeHTML(entry.payload);
    tr.appendChild(tdPayload);

    const tdHash = document.createElement('td');
    const hashSpan = document.createElement('span');
    hashSpan.style.fontFamily = 'monospace';
    hashSpan.style.fontSize = '10px';
    hashSpan.textContent = `${String(entry.hash).slice(0, 16)}...`;
    tdHash.appendChild(hashSpan);

    if (isCompromised) {
      const alertBadge = document.createElement('span');
      alertBadge.style.marginLeft = '8px';
      alertBadge.style.padding = '2px 6px';
      alertBadge.style.borderRadius = '4px';
      alertBadge.style.backgroundColor = '#EF4444';
      alertBadge.style.color = '#FFFFFF';
      alertBadge.style.fontSize = '9px';
      alertBadge.style.fontWeight = 'bold';
      alertBadge.textContent = 'TAMPERED';
      tdHash.appendChild(alertBadge);
    }

    tr.appendChild(tdHash);
    tbodyEl.appendChild(tr);
  });
}

// ============================================================================
// CONTRACT 5: Purple-Team Security Test Suite
// ============================================================================

async function runPurpleTeamAudit() {
  const auditResults = [];
  console.group('=== PURPLE-TEAM VALIDATION HARNESS (#SEC-0202) ===');

  try {
    const maliciousPayload =
  '<' + 'script>window.__pwned=true<' + '/script><' + 'img src=x onerror=alert(1)>';
    const sanitized = escapeHTML(maliciousPayload);

    const testContainer = document.createElement('div');
    testContainer.textContent = sanitized;

    const isNeutralized =
      !sanitized.includes('<' + 'script>') &&
      !sanitized.includes(' onerror=') &&
      window.__pwned === undefined;

    auditResults.push({
      test: 'Red Test 1: Cross-Site Scripting (XSS) Sanitization',
      status: isNeutralized ? 'PASS' : 'FAIL',
      details: isNeutralized
        ? 'Tags escaped into inert HTML entities. Zero payload execution observed.'
        : 'DOM security compromised: script or execution payload preserved.',
    });
  } catch (err) {
    auditResults.push({ test: 'Red Test 1: XSS Sanitization', status: 'FAIL', details: err.message });
  }

  try {
    const mockChain = [];
    let prev = GENESIS_HASH;

    for (let i = 0; i < 3; i++) {
      const timestamp = 1700000000000 + i * 1000;
      const actor = `ACTOR_0${i}`;
      const payload = `RECORD_PAYLOAD_${i}`;
      const hash = await canonicalEntryHash({ index: i, timestamp, actor, payload, prevHash: prev });
      mockChain.push({ index: i, timestamp, actor, payload, prevHash: prev, hash });
      prev = hash;
    }

    mockChain[1].payload = 'TAMPERED_RECORD_PAYLOAD_1';

    const verification = await verifyLedgerIntegrity(mockChain);
    const successfullyCaught = verification.valid === false && verification.brokenIndex === 1;

    auditResults.push({
      test: 'Red Test 2: Out-Of-Bounds Ledger Mutation Detection',
      status: successfullyCaught ? 'PASS' : 'FAIL',
      details: successfullyCaught
        ? `Integrity engine caught mutation at index ${verification.brokenIndex}: "${verification.reason}"`
        : 'Integrity failure: Modified payload passed without cryptographic invalidation.',
    });
  } catch (err) {
    auditResults.push({ test: 'Red Test 2: Tamper Detection', status: 'FAIL', details: err.message });
  }

  try {
    const testPin = '9999';
    await setupVaultPin(testPin);

    await verifyVaultPin('0001');
    await verifyVaultPin('0002');
    const attempt3 = await verifyVaultPin('0003');
    const attempt4 = await verifyVaultPin(testPin);

    const lockoutActive =
      attempt3.locked === true &&
      attempt4.locked === true &&
      attempt4.success === false;

    auditResults.push({
      test: 'Red Test 3: Brute-Force 3-Attempt Lockout Enforcement',
      status: lockoutActive ? 'PASS' : 'FAIL',
      details: lockoutActive
        ? `Vault engaged lockout. Valid credential blocked during cooldown window (${attempt4.remainingMs}ms remaining).`
        : 'Rate limiting failed: Vault allowed evaluation during active lockout window.',
    });
  } catch (err) {
    auditResults.push({ test: 'Red Test 3: Lockout Enforcement', status: 'FAIL', details: err.message });
  }

  try {
    const probeKey = 999999;
    const testBlock = {
      index: probeKey,
      timestamp: Date.now(),
      actor: 'SYS_TEST_RUNNER',
      payload: 'PERSISTENCE_VERIFICATION_PROBE',
      prevHash: GENESIS_HASH,
      hash: 'f'.repeat(64),
    };

    await putRecord('entries', testBlock);
    const retrieved = await getRecord('entries', probeKey);
    const roundTripPassed = retrieved !== null && retrieved.hash === testBlock.hash;

    auditResults.push({
      test: 'Blue Test 4: IndexedDB Persistence & Read/Write Parity',
      status: roundTripPassed ? 'PASS' : 'FAIL',
      details: roundTripPassed
        ? 'Verified complete async write-then-read cycle without schema or hash distortion.'
        : 'Round-trip read failed or returned mismatched hash value.',
    });
  } catch (err) {
    auditResults.push({ test: 'Blue Test 4: IndexedDB Parity', status: 'FAIL', details: err.message });
  }

  console.table(auditResults);
  const passedCount = auditResults.filter((r) => r.status === 'PASS').length;
  const isCompleteSuccess = passedCount === auditResults.length;

  if (isCompleteSuccess) {
    console.log(
      `%c[PASS] ${passedCount}/${auditResults.length} PURPLE-TEAM CHECKS PASSED. All contracts operational.`,
      'color: #10B981; font-weight: bold;'
    );
  } else {
    console.error(
      `[FAIL] ${auditResults.length - passedCount}/${auditResults.length} PURPLE-TEAM CHECKS FAILED. Stage 1 gate blocked.`
    );
  }
  console.groupEnd();

  return {
    passed: isCompleteSuccess,
    passedCount,
    totalCount: auditResults.length,
    results: auditResults,
  };
}

// ============================================================================
// UI GLUE: Hydrate & Wire Buttons
// ============================================================================

const statusBarEl = document.getElementById('status-bar');
const tbodyEl = document.getElementById('ledger-body');
const pinInputEl = document.getElementById('pin-input');
const actorInputEl = document.getElementById('actor-input');
const payloadInputEl = document.getElementById('payload-input');

function setStatus(msg) {
  statusBarEl.textContent = msg;
}

async function refreshLedgerView() {
  const entries = await getAllEntries();
  const report = await verifyLedgerIntegrity(entries);
  renderLedger(entries, tbodyEl, report);
  setStatus(`Entries: ${entries.length} | Valid: ${report.valid} | ${report.reason}`);
}

document.getElementById('btn-setup-pin').addEventListener('click', async () => {
  try {
    await setupVaultPin(pinInputEl.value);
    setStatus('Vault PIN initialized.');
  } catch (err) {
    setStatus(err.message);
  }
});

document.getElementById('btn-verify-pin').addEventListener('click', async () => {
  const res = await verifyVaultPin(pinInputEl.value);
  setStatus(res.message);
});

document.getElementById('btn-append').addEventListener('click', async () => {
  try {
    const actor = actorInputEl.value.trim() || 'OPERATOR';
    const payload = payloadInputEl.value;
    await appendLedgerEntry(actor, payload);
    payloadInputEl.value = '';
    await refreshLedgerView();
  } catch (err) {
    setStatus(err.message);
  }
});

document.getElementById('btn-refresh').addEventListener('click', async () => {
  try {
    await refreshLedgerView();
  } catch (err) {
    setStatus(err.message);
  }
});

document.getElementById('btn-audit').addEventListener('click', async () => {
  const summary = await runPurpleTeamAudit();
  setStatus(`Audit: ${summary.passedCount}/${summary.totalCount} passed (see console).`);
});

refreshLedgerView().catch((err) => setStatus(err.message));