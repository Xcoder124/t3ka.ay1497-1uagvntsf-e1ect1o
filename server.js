const admin = require("firebase-admin");
const express = require("express");
const cors = require("cors");
const jwt = require("jsonwebtoken");
const rateLimit = require("express-rate-limit");
const cookieParser = require("cookie-parser");
const helmet = require("helmet");
const crypto = require("crypto");
const os = require("os");
if (process.env.NODE_ENV !== "production") {
    try { require("dotenv").config(); } catch (_) { /* dotenv optional */ }
}
const SHARD_COUNT = 64;
const GRACE_PERIOD_MS = 5 * 60 * 1000; // soft-close buffer for already-authenticated voters
const CANDIDATE_SECRET = process.env.CANDIDATE_SECRET;
if (!process.env.CANDIDATE_SECRET) {
    throw new Error("CANDIDATE_SECRET is required.");
}
const VOTE_SIGN_SECRET = process.env.VOTE_SIGN_SECRET;
if (!VOTE_SIGN_SECRET) {
    throw new Error("VOTE_SIGN_SECRET is required");
}
const BACKUP_SECRET = process.env.BACKUP_SECRET;
if (!BACKUP_SECRET) {
    throw new Error("BACKUP_SECRET is required");
}
const LVN_ENCRYPTION_KEY = process.env.LVN_ENCRYPTION_KEY;
if (!LVN_ENCRYPTION_KEY) {
    throw new Error("LVN_ENCRYPTION_KEY is required.");
}
const axios = require("axios");
const bcrypt = require("bcrypt");
const createDOMPurify = require('dompurify');
const { JSDOM } = require('jsdom');

// ============================================================================
// SECURITY / PRIVACY FOUNDATIONS (Phase 0 remediation)
// ============================================================================
if (!process.env.JWT_SECRET) throw new Error("JWT_SECRET is required.");
if (!process.env.TURNSTILE_SECRET) {
    if (process.env.NODE_ENV === "production") throw new Error("TURNSTILE_SECRET is required in production.");
    console.warn("TURNSTILE_SECRET not set: captcha checks will fail.");
}

// One master secret must never serve several purposes (audit A9). Each purpose gets its own
// HKDF-derived subkey, so leaking one derived value does not expose the others.
function deriveSubkey(secret, label) {
    return Buffer.from(
        crypto.hkdfSync("sha256", Buffer.from(String(secret)), Buffer.from("e-boto-tcihs/v1"), Buffer.from(label), 32)
    );
}
const CSP_NONCE_KEY = deriveSubkey(process.env.JWT_SECRET, "csp-nonce");
const RECEIPT_MASK_KEY = deriveSubkey(process.env.JWT_SECRET, "receipt-mask");
const BALLOT_RETRY_KEY = deriveSubkey(VOTE_SIGN_SECRET, "ballot-retry");
const RECEIPT_COMMIT_KEY = deriveSubkey(VOTE_SIGN_SECRET, "receipt-commit");
const RECOVERY_SEAL_KEY = deriveSubkey(VOTE_SIGN_SECRET, "recovery-seal");

// ============================================================================
// 🔐 QR RECOVERY (spec v3): Ed25519 credentials + P-256/HKDF/AES-256-GCM envelope.
// The previous hand-rolled ECIES (HMAC-CTR stream cipher, FNV checksum, and a private key derived from a
// PUBLIC fallback seed) was removed. See ./qr-recovery.js for the authoritative implementation.
// ============================================================================
const QR = require("./qr-recovery");
const ElectionMgmt = require("./election-management");

// Roles explicitly assigned permission to use the Admin QR Recovery Scanner
const QR_SCAN_ASSIGNED_ROLES = new Set([
    "superadmin",
    "super",
    "admin",
    "election_officer",
    "adviser",
    "advisor"
]);

function isRoleAssignedToQrScanner(role, explicitFlag) {
    if (explicitFlag === false) return false;
    if (explicitFlag === true) return true;
    const norm = String(role || "").trim().toLowerCase();
    return QR_SCAN_ASSIGNED_ROLES.has(norm);
}

// Backups get their own key. Falls back to BACKUP_SECRET so nothing breaks, but warns.
const BACKUP_KDF_SECRET = process.env.BACKUP_ENCRYPTION_KEY || BACKUP_SECRET;
if (!process.env.BACKUP_ENCRYPTION_KEY) {
    console.warn("BACKUP_ENCRYPTION_KEY not set: backups reuse BACKUP_SECRET (also protects stored access codes). Set a separate value.");
}

const RECOVERY_TTL_MS = 15 * 60 * 1000;   // retry window after a committed ballot
const TIME_BUCKET_MS = 15 * 60 * 1000;    // voter-side timestamps are coarsened to this bucket
const HEX64 = /^[a-f0-9]{64}$/;

// Voter-side time is rounded so it can no longer be matched to a ballot's exact createdAt.
function coarseTimestamp(ms = Date.now()) {
    return admin.firestore.Timestamp.fromMillis(Math.floor(ms / TIME_BUCKET_MS) * TIME_BUCKET_MS);
}
function coarseMillis(ms = Date.now()) {
    return Math.floor(ms / TIME_BUCKET_MS) * TIME_BUCKET_MS;
}

// Keyed retry key. The old value was sha256(voterId + selections): anyone who could read the
// voter collection could brute-force the (small) selection space and recover each ballot.
function ballotRetryKey(hashedLVN, canonicalSelections) {
    return crypto.createHmac("sha256", BALLOT_RETRY_KEY).update(`${hashedLVN}:${canonicalSelections}`).digest("hex");
}
// Lets the server confirm "this receipt belongs to this voter" WITHOUT storing which ballot is theirs.
function receiptCommitment(hashedLVN, receipt) {
    return crypto.createHmac("sha256", RECEIPT_COMMIT_KEY).update(`${hashedLVN}:${receipt}`).digest("hex");
}
function sealJson(obj) {
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv("aes-256-gcm", RECOVERY_SEAL_KEY, iv);
    const ct = Buffer.concat([cipher.update(JSON.stringify(obj), "utf8"), cipher.final()]);
    return [iv.toString("hex"), cipher.getAuthTag().toString("hex"), ct.toString("hex")].join(":");
}
function openSealedJson(blob) {
    try {
        if (typeof blob !== "string") return null;
        const [ivHex, tagHex, ctHex] = blob.split(":");
        const decipher = crypto.createDecipheriv("aes-256-gcm", RECOVERY_SEAL_KEY, Buffer.from(ivHex, "hex"));
        decipher.setAuthTag(Buffer.from(tagHex, "hex"));
        return JSON.parse(Buffer.concat([decipher.update(Buffer.from(ctHex, "hex")), decipher.final()]).toString("utf8"));
    } catch (_) {
        return null;
    }
}

// A crash-on-rejection used to wipe every in-memory cache (audit A11).
process.on("unhandledRejection", (reason) => {
    console.error("[UNHANDLED REJECTION]", (reason && reason.stack) || reason);
});
process.on("uncaughtException", (err) => {
    console.error("[UNCAUGHT EXCEPTION] exiting so the host restarts cleanly:", err);
    setTimeout(() => process.exit(1), 250);
});

// --- RENDER: Explicit Firebase Admin Initialization ---
const privateKey = process.env.FIREBASE_PRIVATE_KEY;
if (!privateKey) {
    console.error("ERROR: FIREBASE_PRIVATE_KEY environment variable is missing!");
    console.error("Available env vars:", Object.keys(process.env).filter(k => k.includes('FIREBASE')));
    process.exit(1);
}

const FIREBASE_DATABASE_URL = (process.env.FIREBASE_DATABASE_URL || "").trim() ||
    `https://${process.env.FIREBASE_PROJECT_ID}-default-rtdb.asia-southeast1.firebasedatabase.app`;
if (!process.env.FIREBASE_DATABASE_URL) {
    console.warn("⚠️  FIREBASE_DATABASE_URL not set: defaulting to asia-southeast1 RTDB URL.");
}

try {
    admin.initializeApp({
        credential: admin.credential.cert({
            projectId: process.env.FIREBASE_PROJECT_ID,
            clientEmail: process.env.FIREBASE_CLIENT_EMAIL,
            privateKey: privateKey.replace(/\\n/g, '\n'),
        }),
        databaseURL: FIREBASE_DATABASE_URL
    });
    console.log("Firebase Admin initialized successfully");
} catch (error) {
    console.error("Firebase initialization failed:", error.message);
    process.exit(1);
}

const rtdb = admin.database();

console.log("=== SERVER STARTING ===");
console.log("NODE_ENV:", process.env.NODE_ENV);
console.log("FIREBASE_PROJECT_ID exists:", !!process.env.FIREBASE_PROJECT_ID);
console.log("FIREBASE_CLIENT_EMAIL exists:", !!process.env.FIREBASE_CLIENT_EMAIL);
console.log("FIREBASE_PRIVATE_KEY exists:", !!process.env.FIREBASE_PRIVATE_KEY);
console.log("GITHUB_REPO exists:", !!process.env.GITHUB_REPO);
console.log("GITHUB_TOKEN exists:", !!process.env.GITHUB_TOKEN);

const app = express();

// Express 4 does not forward rejected promises from async handlers; wrap route handlers so a
// failure becomes a 500 instead of a hung request. Harmless on Express 5.
for (const method of ["get", "post", "put", "patch", "delete", "all"]) {
    const original = app[method].bind(app);
    app[method] = function (...args) {
        if (method === "get" && args.length === 1) return original(...args); // app.get('setting')
        const wrapped = args.map((fn, i) => {
            if (i === 0 || typeof fn !== "function" || fn.length >= 4) return fn;
            return function (req, res, next) {
                try {
                    const out = fn(req, res, next);
                    if (out && typeof out.catch === "function") out.catch(next);
                } catch (e) { next(e); }
            };
        });
        return original(...wrapped);
    };
}

// --- MIDDLEWARE & APP CONFIG ---
app.set('trust proxy', 1);
// Small default body limit (DoS + cost). Only candidate upload needs more.
const jsonSmall = express.json({ limit: '100kb' });
const jsonLarge = express.json({ limit: '2mb' });
app.use((req, res, next) => (req.path === '/admin/add-party' ? jsonLarge : jsonSmall)(req, res, next));
app.use(cookieParser());

// ============================================================================
// REAL-TIME TELEMETRY RING BUFFER (Firebase, Cloudflare, Render, Node Process)
// ============================================================================
const TELEMETRY_WINDOW = 10;
const MEMORY_LIMIT_BYTES = (Number(process.env.MEMORY_LIMIT_MB) || 512) * 1024 * 1024;

const EBTelemetry = {
    app:    { s: [], updatedAt: null, voter: null, admin: null },
    server: { s: [], updatedAt: null },
    fb:     { s: [], updatedAt: null },
    auth:   { s: [], updatedAt: null },
    dbr:    { s: [], updatedAt: null },
    dbw:    { s: [], updatedAt: null },
    dbl:    { s: [], updatedAt: null },
    dbu:    { s: [], updatedAt: null },
    api:    { s: [], updatedAt: null },
    fail:   { s: [], updatedAt: null },
    cpu:    { s: [], updatedAt: null },
    mem:    { s: [], updatedAt: null },
    queue:  { s: [], updatedAt: null },
    vote:   { submitted: 0, confirmed: 0, stuck: 0, updatedAt: null },
    httpBucket: { latencies: [], total: 0, errors5xx: 0 },
    slowRequestTimestamps: [],
    slowdownTimestamps: [],
    connIncidents24h: [],
    requestLog1h: [],      // { ts, ms, status, route }
    failedRequests: [],    // last 100 failed requests (>= 400)
    rtdbConnected: null,
    providers: {
        render: { indicator: null, description: null, updatedAt: null },
        cloudflare: { indicator: null, description: null, updatedAt: null },
        turnstile: { ok: 0, fail: 0, lastError: null, updatedAt: null }
    },
    push(key, val) {
        const slot = this[key];
        if (!slot || !Array.isArray(slot.s)) return;
        slot.s.push(val);
        if (slot.s.length > TELEMETRY_WINDOW) slot.s.shift();
        slot.updatedAt = Date.now();
    }
};

// Track real HTTP latency & 5xx error rates without polluting metrics with health polls
app.use((req, res, next) => {
    if (req.path === "/api/system/health" || req.path === "/api/admin/system-health/readings") {
        return next();
    }
    const startNs = process.hrtime.bigint();
    res.on("finish", () => {
        const ms = Number(process.hrtime.bigint() - startNs) / 1e6;
        EBTelemetry.httpBucket.total++;
        EBTelemetry.httpBucket.latencies.push(ms);
        if (EBTelemetry.httpBucket.latencies.length > 500) EBTelemetry.httpBucket.latencies.shift();
        if (res.statusCode >= 500) EBTelemetry.httpBucket.errors5xx++;
        const ts = Date.now();
        const routePath = (req.route && req.route.path) ? String(req.route.path) : req.path;
        if (ms > 1000) {
            EBTelemetry.slowRequestTimestamps.push(ts);
            if (EBTelemetry.slowRequestTimestamps.length > 500) EBTelemetry.slowRequestTimestamps.shift();
        }
        EBTelemetry.requestLog1h.push({ ts, ms, status: res.statusCode, route: `${req.method} ${routePath}` });
        if (EBTelemetry.requestLog1h.length > 2000) EBTelemetry.requestLog1h.shift();

        if (res.statusCode >= 400) {
            let category = "Other";
            if (req.path.startsWith("/vote") || req.path.startsWith("/verify-vote")) category = "Voting";
            else if (req.path === "/verify" || req.path === "/admin/login") category = "Login";
            else if (req.path.startsWith("/admin") || req.path.startsWith("/api/admin")) category = "Admin";
            const reason = res.statusCode === 401 || res.statusCode === 403 ? "Unauthorized / Rejected"
                : res.statusCode === 429 ? "Rate limit exceeded"
                : res.statusCode >= 500 ? "Server error"
                : "Bad request / Validation";
            EBTelemetry.failedRequests.unshift({
                timestamp: new Date(ts).toISOString(),
                category,
                whatFailed: `${req.method} ${req.path}`,
                reason,
                status: res.statusCode
            });
            if (EBTelemetry.failedRequests.length > 100) EBTelemetry.failedRequests.pop();
        }
    });
    next();
});


// --- SECURITY: ENHANCED HELMET CONFIGURATION (FIXED FOR HELMET v7) ---

const envOrigins = (process.env.ALLOWED_ORIGINS || "")
    .split(",")
    .map(o => o.trim())
    .filter(Boolean);

const devDefaultOrigins = [
    "http://127.0.0.1:5500",
    "http://localhost:3000",
    "http://localhost:5500"
];

const allowedOrigins = Array.from(new Set(
    process.env.NODE_ENV === "production"
        ? envOrigins
        : [...devDefaultOrigins, ...envOrigins]
));

if (process.env.NODE_ENV === "production" && allowedOrigins.length === 0) {
    console.warn("⚠️  ALLOWED_ORIGINS is empty in production: all browser CORS requests will be rejected.");
}

const corsOptions = {
    origin: function (origin, callback) {
        if (!origin) return callback(null, true);

        const cleanOrigin = origin.trim();

        if (allowedOrigins.includes(cleanOrigin)) {
            return callback(null, true);
        }

        return callback(new Error("CORS Policy: Origin not allowed"));
    },
    credentials: true,
    methods: ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allowedHeaders: [
        "Content-Type",
        "Authorization",
        "X-CSRF-Token",
        "x-csrf-token",
        "X-Admin-Key",
        "X-Reauth-Token",
        "x-ai-service-key",
        "x-tsf-Client-Surface",
        "x-tsf-Device-Class",
        "x-tsf-PC-Device-ID"
    ]
};

// ✅ APPLY TO ALL REAL REQUESTS
app.use(cors(corsOptions));

// ✅ HANDLE PREFLIGHT REQUESTS
app.options(/.*/, cors(corsOptions)); // regex form works on Express 4 and 5


// CSP Middleware with Signed Nonce Support - HELMET v7 COMPATIBLE
app.use((req, res, next) => {
    req.cspNonce = generateNonce();

    helmet.contentSecurityPolicy({
        directives: {
            defaultSrc: ["'self'"],

            scriptSrc: [
                "'self'",
                `'nonce-${req.cspNonce}'`,
                "https://cdnjs.cloudflare.com",
                "https://www.gstatic.com",
                "https://challenges.cloudflare.com",
                "https://cdn.jsdelivr.net"
            ],

            frameSrc: [
                "'self'",
                "https://challenges.cloudflare.com"
            ],

            styleSrc: [
                "'self'",
                "https://fonts.googleapis.com",
                "https://cdnjs.cloudflare.com",
                "'unsafe-inline'"
            ],

            connectSrc: [
                "'self'",
                "https://identitytoolkit.googleapis.com",
                "https://securetoken.googleapis.com",
                "https://challenges.cloudflare.com",
                ...(process.env.API_PUBLIC_URL ? [process.env.API_PUBLIC_URL.trim()] : []),
                ...allowedOrigins
            ],

            fontSrc: [
                "'self'",
                "https://fonts.gstatic.com",
                "https://cdnjs.cloudflare.com"
            ],

            imgSrc: [
                "'self'",
                "data:",
                "blob:",
                "https://firebasestorage.googleapis.com",
                "https://ui-avatars.com"
            ],

            frameAncestors: ["'none'"]
        }
    })(req, res, next);
});

const envAiOrigins = (process.env.ALLOWED_AI_ORIGINS || "")
    .split(",")
    .map(o => o.trim())
    .filter(Boolean);
const ALLOWED_AI_ORIGINS = envAiOrigins.length > 0 ? envAiOrigins : allowedOrigins;
const AI_SERVICE_KEY = process.env.AI_SERVICE_KEY;
if (!AI_SERVICE_KEY) {
    console.warn('⚠️  AI_SERVICE_KEY not set. AI Service authentication will be disabled.');
}

const db = admin.firestore();

// GLOBAL VARIABLES
const MAX_ATTEMPTS = 3;
const LOCK_TIME = 30 * 1000; // 30 sec
const AUDIT_CHAIN_DOC = db.collection("_meta").doc("chain_head");
const MASK_SECRET = process.env.JWT_SECRET;
let liveSystemStatus = {
    isLive: false,
    isQueue: false,
    isPaused: false,
    isMockElection: false,
    endTime: null
};

let unifiedElectionConfigCache = null;
let unifiedElectionConfigLoadedAt = 0;
const UNIFIED_CONFIG_CACHE_TTL_MS = 15 * 1000;

async function getUnifiedElectionConfig(forceRefresh = false) {
    const now = Date.now();
    if (!forceRefresh && unifiedElectionConfigCache && (now - unifiedElectionConfigLoadedAt) < UNIFIED_CONFIG_CACHE_TTL_MS) {
        return unifiedElectionConfigCache;
    }
    const [statusDoc, configDoc, rtdbSnap] = await Promise.all([
        db.collection("settings").doc("electionStatus").get(),
        db.collection("settings").doc("config").get(),
        rtdb.ref("status").once("value")
    ]);
    const electionStatusDoc = statusDoc.exists ? (statusDoc.data() || {}) : {};
    const configDocData = configDoc.exists ? (configDoc.data() || {}) : {};
    const rtdbStatus = rtdbSnap.val() || {};
    liveSystemStatus = { ...rtdbStatus };
    const unified = ElectionMgmt.migrateLegacyConfig({
        electionStatusDoc,
        configDoc: configDocData,
        rtdbStatus
    });
    unifiedElectionConfigCache = unified;
    unifiedElectionConfigLoadedAt = now;
    return unified;
}

async function updateUnifiedElectionConfig({ expectedVersion, req, auditAction, reason = null, mutator }) {
    const statusRef = db.collection("settings").doc("electionStatus");
    const configRef = db.collection("settings").doc("config");
    let previousSnapshot = null;
    let nextConfig = null;

    const rtdbSnap = await rtdb.ref("status").once("value");
    const rtdbStatus = rtdbSnap.val() || {};

    await db.runTransaction(async (tx) => {
        const [statusDoc, configDoc] = await Promise.all([tx.get(statusRef), tx.get(configRef)]);
        const current = ElectionMgmt.migrateLegacyConfig({
            electionStatusDoc: statusDoc.exists ? (statusDoc.data() || {}) : {},
            configDoc: configDoc.exists ? (configDoc.data() || {}) : {},
            rtdbStatus
        });

        if (expectedVersion !== undefined && expectedVersion !== null && Number(expectedVersion) !== current.configVersion) {
            const err = new Error("Configuration was modified by another administrator. Refresh and try again.");
            err.code = "STALE_CONFIG";
            err.currentVersion = current.configVersion;
            throw err;
        }

        previousSnapshot = JSON.parse(JSON.stringify(current));
        const mutated = await mutator(current);
        const nextVersion = current.configVersion + 1;

        nextConfig = {
            ...current,
            operational: mutated.operational || current.operational,
            schedule: mutated.schedule || current.schedule,
            configVersion: nextVersion
        };

        tx.set(statusRef, {
            configVersion: nextVersion,
            electionId: nextConfig.electionId,
            timezone: nextConfig.timezone,
            isPaused: nextConfig.operational.isPaused === true,
            activeGrade: nextConfig.operational.activeGrade,
            gradeSessions: nextConfig.operational.gradeSessions,
            votingTimeLimitMinutes: nextConfig.operational.votingTimeLimitMinutes,
            schedule: nextConfig.schedule,
            updatedAt: admin.firestore.FieldValue.serverTimestamp(),
            updatedBy: req.user?.email || req.user?.uid || "admin"
        }, { merge: true });

        tx.set(configRef, {
            voterTimeoutMinutes: nextConfig.operational.votingTimeLimitMinutes,
            updatedAt: admin.firestore.FieldValue.serverTimestamp()
        }, { merge: true });
    });

    const lifecycle = ElectionMgmt.deriveElectionLifecycle(nextConfig, Date.now());
    const rtdbUpdates = {
        "status/isLive": nextConfig.operational.isLive === true,
        "status/isPaused": nextConfig.operational.isPaused === true,
        "status/isQueue": nextConfig.operational.isQueue === true,
        "status/isMockElection": nextConfig.operational.isMockElection === true,
        "status/lifecycleState": lifecycle.state,
        "status/configVersion": nextConfig.configVersion
    };
    await rtdb.ref("/").update(rtdbUpdates);

    unifiedElectionConfigCache = nextConfig;
    unifiedElectionConfigLoadedAt = Date.now();
    liveSystemStatus = {
        ...liveSystemStatus,
        isLive: nextConfig.operational.isLive === true,
        isPaused: nextConfig.operational.isPaused === true,
        isQueue: nextConfig.operational.isQueue === true,
        isMockElection: nextConfig.operational.isMockElection === true,
        lifecycleState: lifecycle.state,
        configVersion: nextConfig.configVersion
    };

    await db.collection("admin_audit").add({
        action: String(auditAction || "UPDATE_ELECTION_CONFIG"),
        adminId: req.user?.uid || null,
        adminEmail: req.user?.email || null,
        electionId: nextConfig.electionId,
        previousValue: previousSnapshot,
        newValue: nextConfig,
        reason: reason ? sanitizeInput(String(reason)) : null,
        ip: req.ip || null,
        createdAt: admin.firestore.FieldValue.serverTimestamp()
    }).catch(() => {});

    return { config: nextConfig, lifecycle };
}
let institutionProfileCache = null;
let institutionProfileLoadedAt = 0;
const INSTITUTION_PROFILE_CACHE_TTL_MS = 30 * 60 * 1000;

function defaultInstitutionProfile() {
    return {
        profile: {
            schoolName: "",
            orgName: "",
            adminName: "",
            adminTitle: "",
            adminEmail: "",
            authorized: false
        },
        branding: {
            logoDataUrl: "",
            logoName: "",
            primary: "#1f5a0a",
            accent: "#2a6f12",
            supporting: "#7bbf3a"
        },
        organizations: [],
        setupWizard: null,
        updatedAt: null,
        updatedBy: null
    };
}

function normalizeInstitutionProfile(raw = {}) {
    const base = defaultInstitutionProfile();
    const p = raw.profile || {};
    const b = raw.branding || {};
    const orgsRaw = Array.isArray(raw.organizations) ? raw.organizations : [];
    const orgs = [];
    for (const o of orgsRaw) {
        const name = String(o || "").trim();
        if (name && !orgs.includes(name) && orgs.length < 10) orgs.push(name);
    }
    const orgName = String(p.orgName || "").trim();
    if (orgName && !orgs.includes(orgName) && orgs.length < 10) orgs.unshift(orgName);

    const hexOr = (val, fb) => (/^#[0-9a-fA-F]{6}$/.test(String(val || "").trim()) ? String(val).trim() : fb);
    return {
        profile: {
            schoolName: String(p.schoolName || "").trim(),
            orgName,
            adminName: String(p.adminName || "").trim(),
            adminTitle: String(p.adminTitle || "").trim(),
            adminEmail: String(p.adminEmail || "").trim(),
            authorized: p.authorized === true
        },
        branding: {
            logoDataUrl: typeof b.logoDataUrl === "string" ? b.logoDataUrl : "",
            logoName: String(b.logoName || "").trim(),
            primary: hexOr(b.primary, base.branding.primary),
            accent: hexOr(b.accent, base.branding.accent),
            supporting: hexOr(b.supporting, base.branding.supporting)
        },
        organizations: orgs,
        setupWizard: raw.setupWizard && typeof raw.setupWizard === "object" ? raw.setupWizard : null,
        updatedAt: raw.updatedAt?.toDate ? raw.updatedAt.toDate().toISOString() : (raw.updatedAt || null),
        updatedBy: raw.updatedBy || null
    };
}

async function getInstitutionProfile(forceRefresh = false) {
    const now = Date.now();
    if (!forceRefresh && institutionProfileCache && (now - institutionProfileLoadedAt) < INSTITUTION_PROFILE_CACHE_TTL_MS) {
        return institutionProfileCache;
    }
    const doc = await db.collection("settings").doc("institutionProfile").get();
    const normalized = normalizeInstitutionProfile(doc.exists ? (doc.data() || {}) : {});
    institutionProfileCache = normalized;
    institutionProfileLoadedAt = now;
    return normalized;
}

async function saveInstitutionProfile(body, req) {
    const current = await getInstitutionProfile(false);
    const incoming = body || {};
    const pIn = incoming.profile || {};
    const bIn = incoming.branding || {};

    const schoolName = pIn.schoolName !== undefined ? String(pIn.schoolName).trim() : current.profile.schoolName;
    const orgName = pIn.orgName !== undefined ? String(pIn.orgName).trim() : current.profile.orgName;
    const adminName = pIn.adminName !== undefined ? String(pIn.adminName).trim() : current.profile.adminName;
    const adminTitle = pIn.adminTitle !== undefined ? String(pIn.adminTitle).trim() : current.profile.adminTitle;
    const adminEmail = pIn.adminEmail !== undefined ? String(pIn.adminEmail).trim() : current.profile.adminEmail;
    const authorized = pIn.authorized !== undefined ? (pIn.authorized === true) : current.profile.authorized;

    if (incoming.requireComplete !== false && incoming.profile) {
        if (schoolName.length < 3) {
            const err = new Error("Enter the full institution name (at least 3 characters).");
            err.code = "VALIDATION_ERROR"; throw err;
        }
        if (orgName.length < 3) {
            const err = new Error("Enter the organization name (at least 3 characters).");
            err.code = "VALIDATION_ERROR"; throw err;
        }
        if (adminName.length < 2) {
            const err = new Error("Enter the name of the responsible administrator.");
            err.code = "VALIDATION_ERROR"; throw err;
        }
        if (adminEmail && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(adminEmail)) {
            const err = new Error("Enter a valid contact email address.");
            err.code = "VALIDATION_ERROR"; throw err;
        }

    }

    const checkHex = (val, label, fb) => {
        if (val === undefined) return fb;
        const v = String(val).trim();
        if (!/^#[0-9a-fA-F]{6}$/.test(v)) {
            const err = new Error(label + " must be a 6-digit hex color such as #1f5a0a.");
            err.code = "VALIDATION_ERROR"; throw err;
        }
        return v;
    };

    const logoDataUrl = bIn.logoDataUrl !== undefined ? String(bIn.logoDataUrl || "") : current.branding.logoDataUrl;
    if (logoDataUrl) {
        if (!logoDataUrl.startsWith("data:image/")) {
            const err = new Error("Invalid logo format.");
            err.code = "VALIDATION_ERROR"; throw err;
        }
        if (logoDataUrl.length > 2800000) {
            const err = new Error("Logo file must be 2 MB or smaller.");
            err.code = "VALIDATION_ERROR"; throw err;
        }
    }

    const nextNormalized = normalizeInstitutionProfile({
        profile: { schoolName, orgName, adminName, adminTitle, adminEmail, authorized },
        branding: {
            logoDataUrl,
            logoName: bIn.logoName !== undefined ? String(bIn.logoName || "").trim() : current.branding.logoName,
            primary: checkHex(bIn.primary, "Primary color", current.branding.primary),
            accent: checkHex(bIn.accent, "Accent color", current.branding.accent),
            supporting: checkHex(bIn.supporting, "Supporting color", current.branding.supporting)
        },
        organizations: Array.isArray(incoming.organizations) ? incoming.organizations : current.organizations,
        setupWizard: incoming.setupWizard !== undefined
            ? { ...(current.setupWizard || {}), ...(incoming.setupWizard || {}) }
            : current.setupWizard,
        updatedAt: new Date().toISOString(),
        updatedBy: req.user?.email || req.user?.uid || "admin"
    });

    await db.collection("settings").doc("institutionProfile").set({
        profile: nextNormalized.profile,
        branding: nextNormalized.branding,
        organizations: nextNormalized.organizations,
        setupWizard: nextNormalized.setupWizard,
        updatedAt: admin.firestore.FieldValue.serverTimestamp(),
        updatedBy: nextNormalized.updatedBy
    }, { merge: true });

    institutionProfileCache = nextNormalized;
    institutionProfileLoadedAt = Date.now();

    await db.collection("admin_audit").add({
        action: "UPDATE_INSTITUTION_PROFILE",
        adminId: req.user?.uid || null,
        adminEmail: req.user?.email || null,
        previousValue: { profile: current.profile, organizations: current.organizations },
        newValue: { profile: nextNormalized.profile, organizations: nextNormalized.organizations },
        ip: req.ip || null,
        createdAt: admin.firestore.FieldValue.serverTimestamp()
    }).catch(() => {});

    return nextNormalized;
}

const STRICT_PROTOCOLS_DEFAULT_MAX_DEVICES = 30;
const STRICT_PROTOCOLS_MAX_LIMIT = 60;
const STRICT_PROTOCOLS_CACHE_TTL_MS = 30 * 1000;
const strictProtocolsCache = {
    settings: null,
    devices: null,
    tokens: null,
    loadedAt: 0
};
let dashboardDirty = false;
let dashboardSaving = false;
function markDashboardDirty() {
    dashboardDirty = true;
}
let LiveVoterStatus = {};
const POSITION_TITLES = {
    president: "President",
    vp: "Vice President",
    secretary: "Secretary",
    treasurer: "Treasurer",
    auditor: "Auditor",
    pio: "P.I.O",
    protocol: "Protocol Officer",
    rep7: "Grade 7 Representative",
    rep8: "Grade 8 Representative",
    rep9: "Grade 9 Representative",
    rep10: "Grade 10 Representative",
    rep11: "Grade 11 Representative",
    rep12: "Grade 12 Representative"
};

function getPositionTitle(position) {
    return POSITION_TITLES[position] || position;
}

const MOCK_CANDIDATES = [
    {
        position: "president",
        options: [
            { name: "Juan Dela Cruz", party: "UNITY", image: "", hash: "mock_president_aabbcc11" },
            { name: "Maria Santos", party: "VISION", image: "", hash: "mock_president_ddeeff22" }
        ]
    },
    {
        position: "vp",
        options: [
            { name: "Carlos Reyes", party: "UNITY", image: "", hash: "mock_vp_aabbcc11" },
            { name: "Ana Villanueva", party: "VISION", image: "", hash: "mock_vp_ddeeff22" }
        ]
    },
    {
        position: "secretary",
        options: [
            { name: "Liza Bautista", party: "UNITY", image: "", hash: "mock_sec_aabbcc11" },
            { name: "Jose Torres", party: "VISION", image: "", hash: "mock_sec_ddeeff22" }
        ]
    },
    {
        position: "treasurer",
        options: [
            { name: "Grace Manalo", party: "UNITY", image: "", hash: "mock_tre_aabbcc11" },
            { name: "Ben Flores", party: "VISION", image: "", hash: "mock_tre_ddeeff22" }
        ]
    },
    {
        position: "auditor",
        options: [
            { name: "Nina Cruz", party: "UNITY", image: "", hash: "mock_aud_aabbcc11" },
            { name: "Ramon Soriano", party: "VISION", image: "", hash: "mock_aud_ddeeff22" }
        ]
    },
    {
        position: "pio",
        options: [
            { name: "Ella Mendoza", party: "UNITY", image: "", hash: "mock_pio_aabbcc11" },
            { name: "Mark Tan", party: "VISION", image: "", hash: "mock_pio_ddeeff22" }
        ]
    },
    {
        position: "protocol",
        options: [
            { name: "Cleo Santos", party: "UNITY", image: "", hash: "mock_pro_aabbcc11" },
            { name: "Felix Aquino", party: "VISION", image: "", hash: "mock_pro_ddeeff22" }
        ]
    },
    {
        position: "rep7",
        options: [
            { name: "Kim Ramos", party: "UNITY", image: "", hash: "mock_rep7_aabbcc11" },
            { name: "Leo Garcia", party: "VISION", image: "", hash: "mock_rep7_ddeeff22" }
        ]
    },
    {
        position: "rep8",
        options: [
            { name: "Mia Dela Rosa", party: "UNITY", image: "", hash: "mock_rep8_aabbcc11" },
            { name: "Sam Navarro", party: "VISION", image: "", hash: "mock_rep8_ddeeff22" }
        ]
    },
    {
        position: "rep9",
        options: [
            { name: "Jay Domingo", party: "UNITY", image: "", hash: "mock_rep9_aabbcc11" },
            { name: "Rosa Pascual", party: "VISION", image: "", hash: "mock_rep9_ddeeff22" }
        ]
    },
    {
        position: "rep10",
        options: [
            { name: "Pia Castillo", party: "UNITY", image: "", hash: "mock_rep10_aabbcc11" },
            { name: "Noel Esguerra", party: "VISION", image: "", hash: "mock_rep10_ddeeff22" }
        ]
    },
    {
        position: "rep11",
        options: [
            { name: "Ria Evangelista", party: "UNITY", image: "", hash: "mock_rep11_aabbcc11" },
            { name: "Dave Pangan", party: "VISION", image: "", hash: "mock_rep11_ddeeff22" }
        ]
    },
    {
        position: "rep12",
        options: [
            { name: "Ara Dizon", party: "UNITY", image: "", hash: "mock_rep12_aabbcc11" },
            { name: "Ivan Lozano", party: "VISION", image: "", hash: "mock_rep12_ddeeff22" }
        ]
    }
];
let lastAggregateRebuildAt = 0;
let lastVoteCommittedAt = 0;      // used to ignore the 30 s dashboard flush window
let lastIntegrityResult = null;   // { valid, at, message } from the last real chain verification
let lastAggregateCheck = null;    // { valid, at } from the last aggregate consistency check
const AGGREGATE_REBUILD_COOLDOWN_MS = 5 * 60 * 1000;

async function initializeRealtimeListeners() {
    try {
        // 1. Load initial voterStatus snapshot ONCE at boot
        const initialSnap = await rtdb.ref("voterStatus").once("value");
        LiveVoterStatus = initialSnap.val() || {};
        console.log(`[RTDB] Loaded ${Object.keys(LiveVoterStatus).length} initial voter statuses.`);

        // 2. Attach O(1) delta listeners instead of O(N^2) root .on("value")
        rtdb.ref("voterStatus").on("child_added", (snap) => {
            LiveVoterStatus[snap.key] = snap.val();
        });
        rtdb.ref("voterStatus").on("child_changed", (snap) => {
            LiveVoterStatus[snap.key] = snap.val();
        });
        rtdb.ref("voterStatus").on("child_removed", (snap) => {
            delete LiveVoterStatus[snap.key];
        });

        // 3. Track real RTDB connection state (.info/connected)
        rtdb.ref(".info/connected").on("value", (snap) => {
            EBTelemetry.rtdbConnected = snap.val() === true;
        });

        // 4. Listen to lightweight system status flags
        rtdb.ref("status").on("value", (snap) => {
            liveSystemStatus = snap.val() || {};
        });
    } catch (err) {
        console.error("[RTDB INIT] Failed to initialize delta listeners:", err);
    }
}

initializeRealtimeListeners().catch(err => console.error("[RTDB INIT]", err));

const VotersStaticCache = {
    data: [],
    lastUpdated: null,
    isLoading: false
};

async function getVoterStatusCache() {
    return LiveVoterStatus;
}

const ACCESS_CODE_KEY = crypto.scryptSync(
    process.env.BACKUP_SECRET || "",
    "e-boto-access-code-kdf-salt-v1",
    32
);

setInterval(async () => {
    try {
        await refreshLocalResults();
    } catch (e) {
        console.error("Background dashboard refresh failed:", e);
    }
}, 300000);

setInterval(async () => {
    if (!dashboardDirty) return;
    if (dashboardSaving) return;

    dashboardSaving = true;

    try {
        dashboardDirty = false;
        await saveAggregateDashboard();
    } catch (e) {
        dashboardDirty = true;
        console.error("Dashboard autosave failed:", e);
    } finally {
        dashboardSaving = false;
    }

}, 30000);

async function validateSelections(selections, grade) {
    let candidateMap = GlobalCache.candidates;

    if (!candidateMap || Object.keys(candidateMap).length === 0) {
        const success = await refreshLocalCandidates();
        candidateMap = GlobalCache.candidates;

        if (!success || !candidateMap || Object.keys(candidateMap).length === 0) {
            throw new Error("Candidate cache unavailable");
        }
    }

    const allowedRepPosition = getAllowedRepPositionForGrade(grade);

    const validated = {};
    const missingPositions = [];

    for (const position of Object.keys(selections)) {
        if (!Object.prototype.hasOwnProperty.call(candidateMap, position)) {
            throw new Error(`Invalid position ${position}`);
        }
    }

    for (const [position, options] of Object.entries(candidateMap)) {
        const hasCandidates = Array.isArray(options) && options.length > 0;
        const isRepPosition = MULTI_POSITIONS.includes(position);

        if (isRepPosition && (!allowedRepPosition || position !== allowedRepPosition)) {
            if (selections[position] !== undefined) {
                throw new Error(
                    `Grade ${grade} voters are not authorised to vote for ${getPositionTitle(position)}.`
                );
            }
            continue;
        }

        if (hasCandidates && selections[position] === undefined) {
            missingPositions.push(getPositionTitle(position));
            continue;
        }

        if (selections[position] === undefined) continue;

        if (!GlobalCache.candidateHashMap[position]) {
            throw new Error(`Invalid position ${position}`);
        }

        const selected = selections[position];

        const selectedArray = (Array.isArray(selected) ? selected : [selected])
            .map(s => String(s).trim());

        if (selectedArray.length === 0) {
            throw new Error(`Please vote for ${getPositionTitle(position)}.`);
        }

        if (!MULTI_POSITIONS.includes(position) && selectedArray.length > 1) {
            throw new Error(`Multiple selections are not allowed for ${getPositionTitle(position)}.`);
        }

        if (selectedArray.length > options.length) {
            throw new Error(`Too many selections for ${getPositionTitle(position)}.`);
        }

        if (new Set(selectedArray).size !== selectedArray.length) {
            throw new Error(`Duplicate selections for ${getPositionTitle(position)}.`);
        }

        if (MULTI_POSITIONS.includes(position)) {
            const requiredCount = options.length >= 2 ? 2 : 1;
            if (selectedArray.length !== requiredCount) {
                throw new Error(`Please vote for ${getPositionTitle(position)} (${requiredCount} candidate${requiredCount > 1 ? "s" : ""}).`);
            }
        }

        const resolved = selectedArray.map(sel => {

            if (!/^[a-f0-9]{64}$/.test(sel)) {
                throw new Error(`Tampered selection detected for ${position}`);
            }

            const match = GlobalCache.candidateHashMap[position]?.[sel];

            if (!match) {
                throw new Error(`Invalid candidate for ${position}`);
            }

            return match;
        });

        validated[position] = MULTI_POSITIONS.includes(position)
            ? resolved
            : resolved[0];
    }

    if (missingPositions.length > 0) {
        throw new Error(`Please vote for ${missingPositions.join(", ")}.`);
    }

    return validated;
}

function hashCandidateId(id) {
    if (!process.env.CANDIDATE_SECRET) {
        throw new Error("A Candidate Secret is missing.");
    }

    return crypto.createHmac("sha256", process.env.CANDIDATE_SECRET)
        .update(id)
        .digest("hex");
}

function generateVoteSignature(selections, timestamp, nonce) {
    const payload = JSON.stringify({ selections, timestamp, nonce });
    return crypto.createHmac("sha256", VOTE_SIGN_SECRET)
        .update(payload)
        .digest("hex");
}

function toBase64Url(buffer) {
    return buffer.toString("base64")
        .replace(/\+/g, "-")
        .replace(/\//g, "_")
        .replace(/=+$/g, "");
}

function hashWhitelistToken(rawToken) {
    return crypto.createHash("sha256").update(rawToken).digest("hex");
}

function getManilaDateKey(date) {
    return new Intl.DateTimeFormat("en-CA", {
        timeZone: "Asia/Manila",
        year: "numeric",
        month: "2-digit",
        day: "2-digit"
    }).format(date);
}

function buildWhitelistToken() {
    return `${toBase64Url(crypto.randomBytes(32))}`;
}

const WHITELIST_USE_EXTRA_DEVICES = "extra_devices";
const WHITELIST_USE_PC_VOTING_SESSION = "pc_voting_session";
const BADGE_TRUSTED_STUDENT_DEVICE = "trusted_student_device";
const BADGE_FACILITY_VOTING_DEVICE = "facility_voting_device";
const FACULTY_GRADE_LEVEL = "Faculty";
const FACULTY_DEVICE_NAME_PREFIX = "Faculty Device";
const WHITELIST_TOKEN_ACTIVATION_TTL_MS = 2 * 60 * 60 * 1000;

function normalizeClientIp(value = '') {
    const raw = String(value || '').split(',')[0].trim();
    if (!raw) return "Unknown";
    return raw.replace(/^::ffff:/, '');
}

function getClientIp(req) {
    // Browsers call Render directly, so cf-connecting-ip / x-real-ip / x-forwarded-for are
    // attacker-controlled and made every rate limit bypassable. req.ip honours "trust proxy: 1".
    // Only set TRUST_CF_HEADERS=true if Render is reachable ONLY through Cloudflare.
    const trustCf = process.env.TRUST_CF_HEADERS === "true";
    return normalizeClientIp((trustCf && req.headers["cf-connecting-ip"]) || req.ip || "");
}

function getVotingPcDeviceId(req) {
    const raw = String(req.headers["x-tsf-pc-device-id"] || '').trim();
    return /^[A-Za-z0-9_-]{16,96}$/.test(raw) ? raw : "";
}

function buildAssistedDeviceFingerprint(req, pcDeviceId = "") {
    const ua = (req.headers["user-agent"] || "").replace(/\s+/g, " ").trim().toLowerCase();
    return crypto.createHash("sha256")
        .update(`${ua}|${req.headers['sec-ch-ua'] || ''}|${pcDeviceId ? `pc:${pcDeviceId}` : "legacy"}`)
        .digest("hex");
}

function getOrSetDeviceToken(req, res) {
    const pcHeaderId = getVotingPcDeviceId(req);
    if (pcHeaderId) {
        return crypto.createHash("sha256").update(`pc:${pcHeaderId}`).digest("hex");
    }

    let deviceToken = req.cookies?.["__e-boto_did"] || req.headers["x-tsf-device-id"];
    if (!deviceToken || !/^[a-f0-9]{32}$/.test(String(deviceToken))) {
        deviceToken = crypto.randomBytes(16).toString("hex");
        if (res && !res.headersSent) {
            res.cookie("__e-boto_did", deviceToken, {
                httpOnly: true,
                secure: true,
                sameSite: "none",
                path: "/",
                maxAge: 365 * 24 * 60 * 60 * 1000
            });
        }
    }
    return crypto.createHash("sha256").update(`mob:${deviceToken}`).digest("hex");
}

function getAssistedDeviceFingerprint(req) {
    return buildAssistedDeviceFingerprint(req, getVotingPcDeviceId(req));
}

function getAssistedDeviceFingerprintCandidates(req) {
    const primary = getAssistedDeviceFingerprint(req);
    const legacy = buildAssistedDeviceFingerprint(req);
    return Array.from(new Set([primary, legacy]));
}

function isLikelyPcDeviceRequest(req) {
    const ua = String(req.headers["user-agent"] || "");
    const platform = String(req.headers["sec-ch-ua-platform"] || "");
    const mobileHint = String(req.headers["sec-ch-ua-mobile"] || "").includes("?1");
    const mobileUa = /iphone|ipad|ipod|android|mobile|tablet|silk|kindle|playbook|windows phone/i.test(ua);
    const desktopUa = /windows nt|macintosh|x11|linux x86_64|cros|chrome os/i.test(ua);
    const desktopPlatform = /windows|macos|macintosh|linux|chrome os/i.test(platform);
    return !mobileHint && !mobileUa && (desktopUa || desktopPlatform);
}

function isVotingPcSurfaceRequest(req) {
    return String(req.headers["x-tsf-client-surface"] || "").trim().toLowerCase() === "votepc";
}

function isVotingPcDeviceRequest(req) {
    return isVotingPcSurfaceRequest(req) &&
        String(req.headers["x-tsf-device-class"] || "").trim().toLowerCase() === "pc" &&
        !!getVotingPcDeviceId(req) &&
        isLikelyPcDeviceRequest(req);
}

function isPcVotingSessionRecord(data = {}) {
    return data.badgeType === BADGE_FACILITY_VOTING_DEVICE &&
        data.useFor === WHITELIST_USE_PC_VOTING_SESSION;
}

function getSharedPcDeviceLimit(data = {}) {
    const rawLimit = Number(data.sharedPcDeviceLimit);
    if (data.applyToOtherPcDevicesOnSameIp !== true || !Number.isFinite(rawLimit)) {
        return 1;
    }
    return Math.max(1, Math.floor(rawLimit));
}

function isFacultyGradeLevel(value = "") {
    return String(value || "").trim().toLowerCase() === FACULTY_GRADE_LEVEL.toLowerCase();
}

function buildFacultyDeviceName(number) {
    return `${FACULTY_DEVICE_NAME_PREFIX} ${number}`;
}

function extractFacultyDeviceNumber(data = {}) {
    const numeric = Number(data.facultyDeviceNumber);
    if (Number.isInteger(numeric) && numeric > 0) return numeric;

    const label = `${data.representativeName || ""} ${data.deviceName || ""}`;
    const match = label.match(/e-boto Faculty Device\s+(\d+)/i);
    return match ? Number(match[1]) : null;
}

function getNextFacultyDeviceNumberFromSnapshot(snapshot, now = new Date()) {
    const used = new Set();

    snapshot.forEach((doc) => {
        const data = doc.data() || {};
        const expiresAt = data.expiresAt?.toDate ? data.expiresAt.toDate() : new Date(data.expiresAt || 0);
        const active =
            data.revoked !== true &&
            expiresAt instanceof Date &&
            !Number.isNaN(expiresAt.getTime()) &&
            expiresAt > now;
        const looksFaculty =
            isFacultyGradeLevel(data.representativeGradeLevel || data.gradeLevel) ||
            /^e-boto Faculty Device\s+\d+/i.test(String(data.representativeName || data.deviceName || ""));

        if (!active || !looksFaculty) return;

        const number = extractFacultyDeviceNumber(data);
        if (Number.isInteger(number) && number > 0) used.add(number);
    });

    let next = 1;
    while (used.has(next)) next += 1;
    return next;
}

async function buildFacultyDeviceIdentityForTransaction(tx, now = new Date()) {
    const activeDevicesQuery = db.collection("activated_devices").where("revoked", "==", false);
    const activeDevicesSnap = await tx.get(activeDevicesQuery);
    const facultyDeviceNumber = getNextFacultyDeviceNumberFromSnapshot(activeDevicesSnap, now);
    const label = buildFacultyDeviceName(facultyDeviceNumber);

    return {
        facultyDeviceNumber,
        representativeName: label,
        representativeFirstName: "e-boto",
        deviceName: label
    };
}

function getNextFacultyDeviceNumberFromActiveDevices(devices = []) {
    const used = new Set();
    devices.forEach((device) => {
        const looksFaculty =
            isFacultyGradeLevel(device.representativeGradeLevel || device.gradeLevel) ||
            /^e-boto Faculty Device\s+\d+/i.test(String(device.representativeName || device.deviceName || ""));
        if (!looksFaculty) return;

        const number = extractFacultyDeviceNumber(device);
        if (Number.isInteger(number) && number > 0) used.add(number);
    });

    let next = 1;
    while (used.has(next)) next += 1;
    return next;
}

function isActiveAssistedDeviceData(data, expiresAt, req) {
    if (!data || data.revoked === true) return false;
    if (!(expiresAt instanceof Date) || Number.isNaN(expiresAt.getTime()) || expiresAt <= new Date()) {
        return false;
    }

    if (!isPcVotingSessionRecord(data)) return true;

    const recordIp = normalizeClientIp(data.deviceIp || data.sharedIpScope || "");
    const requestIp = getClientIp(req);
    const recognizedVotingPc = data.pcVotingDevice === true ||
        data.source === "whitelist_token" ||
        data.source === "shared_pc_ip_session";

    return recognizedVotingPc &&
        isVotingPcDeviceRequest(req) &&
        recordIp !== "Unknown" &&
        requestIp !== "Unknown" &&
        recordIp === requestIp;
}

function buildAssistedDeviceStatusPayload(data, expiresAt) {
    return {
        active: true,
        queueBypass: data.queueBypass === true,
        tokenPreview: data.tokenPreview || "----...----",
        representativeName: data.representativeName || "Unknown Representative",
        gradeLevel: data.representativeGradeLevel || "",
        facultyDeviceNumber: extractFacultyDeviceNumber(data),
        badgeType: data.badgeType || BADGE_TRUSTED_STUDENT_DEVICE,
        useFor: data.useFor || "",
        deviceName: data.deviceName || "Representative Device",
        pcVotingSession: isPcVotingSessionRecord(data),
        applyToOtherPcDevicesOnSameIp: data.applyToOtherPcDevicesOnSameIp === true,
        sharedPcDeviceLimit: data.applyToOtherPcDevicesOnSameIp === true ? getSharedPcDeviceLimit(data) : null,
        expiresAt: expiresAt.toISOString()
    };
}

async function findSharedPcVotingSessionForRequest(req) {
    if (!isVotingPcDeviceRequest(req)) return null;

    const deviceIp = getClientIp(req);
    if (!deviceIp || deviceIp === "Unknown") return null;

    const snap = await db.collection("activated_devices")
        .where("deviceIp", "==", deviceIp)
        .get();

    const now = new Date();
    const candidates = [];

    snap.forEach((doc) => {
        const data = doc.data() || {};
        const expiresAt = data.expiresAt?.toDate ? data.expiresAt.toDate() : new Date(data.expiresAt || 0);
        const active =
            data.revoked !== true &&
            data.applyToOtherPcDevicesOnSameIp === true &&
            getSharedPcDeviceLimit(data) >= 2 &&
            isPcVotingSessionRecord(data) &&
            data.pcVotingDevice !== false &&
            expiresAt instanceof Date &&
            !Number.isNaN(expiresAt.getTime()) &&
            expiresAt > now;

        if (active) {
            candidates.push({ id: doc.id, data, expiresAt });
        }
    });

    candidates.sort((a, b) => b.expiresAt - a.expiresAt);
    return candidates[0] || null;
}

async function materializeSharedPcVotingSessionForRequest(req) {
    const sourceSession = await findSharedPcVotingSessionForRequest(req);
    if (!sourceSession) return null;

    const deviceFingerprint = getAssistedDeviceFingerprint(req);
    if (deviceFingerprint === sourceSession.id) {
        return sourceSession;
    }

    const deviceRef = db.collection("activated_devices").doc(deviceFingerprint);
    const deviceSnap = await deviceRef.get();
    const existingData = deviceSnap.exists ? (deviceSnap.data() || {}) : null;
    const existingExpiry = existingData?.expiresAt?.toDate ? existingData.expiresAt.toDate() : new Date(existingData?.expiresAt || 0);

    if (isActiveAssistedDeviceData(existingData, existingExpiry, req)) {
        return { id: deviceFingerprint, data: existingData, expiresAt: existingExpiry };
    }

    if (existingData && existingData.revoked !== true && existingExpiry instanceof Date && !Number.isNaN(existingExpiry.getTime()) && existingExpiry > new Date()) {
        return null;
    }

    const strictSettings = await getStrictProtocolSettings(false);
    const activeDevices = await getActiveWhitelistedDevices(true);
    if (!activeDevices.some(device => device.id === deviceFingerprint) && activeDevices.length >= strictSettings.maxDevices) {
        console.warn("[SHARED PC SESSION] Strict protocol device capacity reached.");
        return null;
    }

    const sourceData = sourceSession.data;
    const sharedPcDeviceLimit = getSharedPcDeviceLimit(sourceData);
    if (!sourceData.tokenHash || sharedPcDeviceLimit < 2) return null;

    const deviceIp = getClientIp(req);
    const representativeGradeLevel = sourceData.representativeGradeLevel || sourceData.gradeLevel || "";
    const isFacultyDeviceToken = isFacultyGradeLevel(representativeGradeLevel);
    const representativeName = sourceData.representativeName || "Unknown Representative";
    const sharedDeviceName = isFacultyDeviceToken
        ? representativeName
        : `${getRepresentativeFirstName(representativeName)} Shared Voting PC`;
    const activeDevicesForSharedToken = activeDevices.filter((device) =>
        device.tokenHash === sourceData.tokenHash &&
        normalizeClientIp(device.deviceIp || "") === deviceIp &&
        device.badgeType === BADGE_FACILITY_VOTING_DEVICE &&
        device.useFor === WHITELIST_USE_PC_VOTING_SESSION &&
        device.revoked !== true
    ).length;

    if (activeDevicesForSharedToken >= sharedPcDeviceLimit) {
        console.warn("[SHARED PC SESSION] Shared PC device limit reached.");
        return null;
    }

    const sharedData = {
        deviceFingerprint,
        deviceName: sharedDeviceName,
        deviceIp,
        representativeName,
        representativeGradeLevel,
        facultyDeviceNumber: isFacultyDeviceToken ? extractFacultyDeviceNumber(sourceData) : null,
        tokenHash: sourceData.tokenHash,
        tokenPreview: sourceData.tokenPreview || "----...----",
        badgeType: BADGE_FACILITY_VOTING_DEVICE,
        useFor: WHITELIST_USE_PC_VOTING_SESSION,
        queueBypass: true,
        revoked: false,
        pcVotingDevice: true,
        clientSurface: "votePC",
        source: "shared_pc_ip_session",
        parentDeviceFingerprint: sourceSession.id,
        sharedIpScope: deviceIp,
        applyToOtherPcDevicesOnSameIp: true,
        sharedPcDeviceLimit,
        activatedAt: admin.firestore.FieldValue.serverTimestamp(),
        lastValidatedAt: admin.firestore.FieldValue.serverTimestamp(),
        expiresAt: admin.firestore.Timestamp.fromDate(sourceSession.expiresAt)
    };

    const tokenRef = db.collection("whitelist_tokens").doc(sourceData.tokenHash);
    let materializedSession = null;

    await db.runTransaction(async (tx) => {
        const [tokenSnap, targetDeviceSnap] = await Promise.all([
            tx.get(tokenRef),
            tx.get(deviceRef)
        ]);

        if (!tokenSnap.exists) return;

        const tokenData = tokenSnap.data() || {};
        const transactionLimit = getSharedPcDeviceLimit(tokenData);
        const tokenAllowsSharedPc =
            tokenData.revoked !== true &&
            tokenData.applyToOtherPcDevicesOnSameIp === true &&
            tokenData.badgeType === BADGE_FACILITY_VOTING_DEVICE &&
            tokenData.useFor === WHITELIST_USE_PC_VOTING_SESSION &&
            transactionLimit >= 2;

        if (!tokenAllowsSharedPc) return;

        const targetData = targetDeviceSnap.exists ? (targetDeviceSnap.data() || {}) : null;
        const targetExpiry = targetData?.expiresAt?.toDate ? targetData.expiresAt.toDate() : new Date(targetData?.expiresAt || 0);
        if (isActiveAssistedDeviceData(targetData, targetExpiry, req)) {
            materializedSession = { id: deviceFingerprint, data: targetData, expiresAt: targetExpiry };
            return;
        }

        if (targetData && targetData.revoked !== true && targetExpiry instanceof Date && !Number.isNaN(targetExpiry.getTime()) && targetExpiry > new Date()) {
            return;
        }

        const activeTokenDevicesSnap = await tx.get(
            db.collection("activated_devices").where("tokenHash", "==", sourceData.tokenHash)
        );
        const countedFingerprints = new Set();
        const transactionNow = new Date();
        activeTokenDevicesSnap.forEach((doc) => {
            const data = doc.data() || {};
            const expiresAt = data.expiresAt?.toDate ? data.expiresAt.toDate() : new Date(data.expiresAt || 0);
            const active =
                data.revoked !== true &&
                normalizeClientIp(data.deviceIp || "") === deviceIp &&
                data.badgeType === BADGE_FACILITY_VOTING_DEVICE &&
                data.useFor === WHITELIST_USE_PC_VOTING_SESSION &&
                expiresAt instanceof Date &&
                !Number.isNaN(expiresAt.getTime()) &&
                expiresAt > transactionNow;
            if (active) countedFingerprints.add(doc.id);
        });
        countedFingerprints.add(sourceSession.id);

        if (!countedFingerprints.has(deviceFingerprint) && countedFingerprints.size >= transactionLimit) {
            return;
        }

        sharedData.sharedPcDeviceLimit = transactionLimit;

        if (isFacultyDeviceToken) {
            const facultyIdentity = await buildFacultyDeviceIdentityForTransaction(tx, new Date());
            sharedData.deviceName = facultyIdentity.deviceName;
            sharedData.representativeName = facultyIdentity.representativeName;
            sharedData.facultyDeviceNumber = facultyIdentity.facultyDeviceNumber;
        }

        tx.set(deviceRef, sharedData, { merge: true });
        tx.set(tokenRef, {
            sharedPcDeviceLimit: transactionLimit,
            sharedPcActivatedDeviceFingerprints: admin.firestore.FieldValue.arrayUnion(sourceSession.id, deviceFingerprint),
            sharedPcLastAppliedAt: admin.firestore.FieldValue.serverTimestamp()
        }, { merge: true });

        materializedSession = {
            id: deviceFingerprint,
            data: {
                ...sharedData,
                activatedAt: new Date(),
                lastValidatedAt: new Date(),
                expiresAt: admin.firestore.Timestamp.fromDate(sourceSession.expiresAt)
            },
            expiresAt: sourceSession.expiresAt
        };
    });

    if (!materializedSession) {
        console.warn("[SHARED PC SESSION] Shared PC transaction did not authorize this device.");
        return null;
    }

    invalidateStrictProtocolsCache();

    return materializedSession;
}

function describeClientDevice(userAgent = '') {
    const ua = String(userAgent || '');

    if (/iphone/i.test(ua)) return "Apple iPhone";
    if (/ipad/i.test(ua)) return "Apple iPad";
    if (/samsung/i.test(ua)) return "Samsung Mobile Device";
    if (/vivo/i.test(ua)) return "vivo Mobile Device";
    if (/oppo/i.test(ua)) return "OPPO Mobile Device";
    if (/huawei/i.test(ua)) return "Huawei Mobile Device";
    if (/android/i.test(ua)) return "Android Mobile Device";
    if (/windows nt|macintosh|x11|linux x86_64|cros|chrome os/i.test(ua)) return "Voting PC Device";

    return "Representative Device";
}

function getRepresentativeFirstName(name = '') {
    return String(name || '').trim().split(/\s+/).filter(Boolean)[0] || 'Representative';
}

function invalidateStrictProtocolsCache() {
    strictProtocolsCache.settings = null;
    strictProtocolsCache.devices = null;
    strictProtocolsCache.tokens = null;
    strictProtocolsCache.loadedAt = 0;
}

async function getStrictProtocolSettings(forceRefresh = false) {
    const now = Date.now();
    if (!forceRefresh && strictProtocolsCache.settings && (now - strictProtocolsCache.loadedAt) < STRICT_PROTOCOLS_CACHE_TTL_MS) {
        return strictProtocolsCache.settings;
    }

    const snap = await db.collection("settings").doc("strictProtocols").get();
    const data = snap.exists ? (snap.data() || {}) : {};
    const maxDevicesRaw = Number(data.maxDevices);
    const maxDevices = Number.isFinite(maxDevicesRaw)
        ? Math.min(STRICT_PROTOCOLS_MAX_LIMIT, Math.max(1, maxDevicesRaw))
        : STRICT_PROTOCOLS_DEFAULT_MAX_DEVICES;

    const settings = { maxDevices };
    strictProtocolsCache.settings = settings;
    strictProtocolsCache.loadedAt = now;
    return settings;
}

async function getActiveWhitelistedDevices(forceRefresh = false) {
    const now = Date.now();
    if (!forceRefresh && strictProtocolsCache.devices && (now - strictProtocolsCache.loadedAt) < STRICT_PROTOCOLS_CACHE_TTL_MS) {
        return strictProtocolsCache.devices;
    }

    const snap = await db.collection("activated_devices")
        .where("revoked", "==", false)
        .get();

    const devices = [];
    snap.forEach((doc) => {
        const data = doc.data() || {};
        const expiresAt = data.expiresAt?.toDate ? data.expiresAt.toDate() : new Date(data.expiresAt || 0);
        if (!(expiresAt instanceof Date) || Number.isNaN(expiresAt.getTime()) || expiresAt <= new Date()) {
            return;
        }

        devices.push({
            id: doc.id,
            deviceName: data.deviceName || "Representative Device",
            representativeName: data.representativeName || "Unknown Representative",
            representativeGradeLevel: data.representativeGradeLevel || "",
            facultyDeviceNumber: extractFacultyDeviceNumber(data),
            tokenHash: data.tokenHash || "",
            tokenPreview: data.tokenPreview || "----...----",
            deviceIp: data.deviceIp || "Unknown",
            badgeType: data.badgeType || BADGE_TRUSTED_STUDENT_DEVICE,
            useFor: data.useFor || WHITELIST_USE_EXTRA_DEVICES,
            queueBypass: data.queueBypass === true,
            pcVotingDevice: data.pcVotingDevice === true,
            applyToOtherPcDevicesOnSameIp: data.applyToOtherPcDevicesOnSameIp === true,
            sharedPcDeviceLimit: data.applyToOtherPcDevicesOnSameIp === true ? getSharedPcDeviceLimit(data) : null,
            source: data.source || "whitelist_token",
            activatedAt: data.activatedAt?.toDate ? data.activatedAt.toDate().toISOString() : null,
            expiresAt: expiresAt.toISOString()
        });
    });

    devices.sort((a, b) => new Date(a.expiresAt) - new Date(b.expiresAt));
    strictProtocolsCache.devices = devices;
    strictProtocolsCache.loadedAt = now;
    return devices;
}

async function getPendingWhitelistTokens(forceRefresh = false) {
    const now = Date.now();
    if (!forceRefresh && strictProtocolsCache.tokens && (now - strictProtocolsCache.loadedAt) < STRICT_PROTOCOLS_CACHE_TTL_MS) {
        return strictProtocolsCache.tokens;
    }

    const snap = await db.collection("whitelist_tokens")
        .where("revoked", "==", false)
        .get();

    const tokens = [];
    snap.forEach((doc) => {
        const data = doc.data() || {};
        const expiresAt = data.expiresAt?.toDate ? data.expiresAt.toDate() : new Date(data.expiresAt || 0);
        const activationLimit = Number(data.activationLimit || 1);
        const activationCount = Number(data.activationCount || 0);
        const isUsable = activationCount < activationLimit;

        if (!(expiresAt instanceof Date) || Number.isNaN(expiresAt.getTime()) || expiresAt <= new Date() || !isUsable) {
            return;
        }

        tokens.push({
            id: doc.id,
            tokenHash: doc.id,
            tokenPreview: data.tokenPreview || "----...----",
            representativeName: data.representativeName || "Unknown Representative",
            representativeFirstName: data.representativeFirstName || getRepresentativeFirstName(data.representativeName),
            gradeLevel: data.gradeLevel || "",
            facultyDeviceNumber: Number.isInteger(Number(data.facultyDeviceNumberPreview)) && Number(data.facultyDeviceNumberPreview) > 0
                ? Number(data.facultyDeviceNumberPreview)
                : extractFacultyDeviceNumber(data),
            badgeType: data.badgeType || BADGE_TRUSTED_STUDENT_DEVICE,
            useFor: data.useFor || WHITELIST_USE_EXTRA_DEVICES,
            privilegeDurationMs: Number(data.privilegeDurationMs || 0),
            requestedPrivilegeExpiresAt: data.requestedPrivilegeExpiresAt?.toDate ? data.requestedPrivilegeExpiresAt.toDate().toISOString() : null,
            applyToOtherPcDevicesOnSameIp: data.applyToOtherPcDevicesOnSameIp === true,
            sharedPcDeviceLimit: data.applyToOtherPcDevicesOnSameIp === true ? getSharedPcDeviceLimit(data) : null,
            activationLimit,
            activationCount,
            expiresAt: expiresAt.toISOString(),
            tokenExpiresAt: expiresAt.toISOString(),
            createdAt: data.createdAt?.toDate ? data.createdAt.toDate().toISOString() : null
        });
    });

    tokens.sort((a, b) => new Date(a.expiresAt) - new Date(b.expiresAt));
    strictProtocolsCache.tokens = tokens;
    strictProtocolsCache.loadedAt = now;
    return tokens;
}

// ============================================
// 🔐 ANTI-REPLAY: FIRESTORE-BACKED NONCE STORE
// ============================================
async function consumeNonce(nonce, jti) {
    const key = crypto.createHash('sha256').update(`${nonce}:${jti}`).digest('hex');
    const ref = db.collection('used_nonces').doc(key);

    let accepted = false;
    await db.runTransaction(async (t) => {
        const doc = await t.get(ref);
        if (doc.exists) return;   // already used — abort without writing
        accepted = true;
        t.set(ref, { usedAt: admin.firestore.FieldValue.serverTimestamp() });
    });

    return accepted;
}

// Purge expired nonces, receipt recovery records, and revocation records every 60 seconds.
setInterval(async () => {
    try {
        const nowTs = admin.firestore.Timestamp.now();
        const nonceCutoff = admin.firestore.Timestamp.fromMillis(Date.now() - 600_000);
        const [nonceSnap, recoverySnap, revokedSnap] = await Promise.all([
            db.collection("used_nonces").where("usedAt", "<", nonceCutoff).limit(200).get(),
            db.collection("receipt_recovery").where("expiresAt", "<", nowTs).limit(200).get(),
            db.collection("revoked_jtis").where("expiresAt", "<", nowTs).limit(200).get()
        ]);
        if (nonceSnap.empty && recoverySnap.empty && revokedSnap.empty) return;
        const batch = db.batch();
        nonceSnap.forEach(doc => batch.delete(doc.ref));
        recoverySnap.forEach(doc => batch.delete(doc.ref));
        revokedSnap.forEach(doc => batch.delete(doc.ref));
        await batch.commit();
    } catch (e) {
        console.error("[CLEANUP] Error:", e);
    }
}, 60_000);

setInterval(async () => {
    try {
        const now = Date.now();
        const snapshot = await db.collection("system_alerts").where("active", "==", true).get();
        snapshot.forEach(async (doc) => {
            const data = doc.data();
            if (data.expiresAt && data.expiresAt.toMillis() < now) {
                await alertManager.expireAlert(doc.id);
            }
        });
    } catch (e) { console.error("Expiry check error:", e); }
}, 1200000);

const QUEUE_MAX_ACTIVE = 70;

async function joinQueue(userId, grade) {
    const gradeKey = `sessionG${grade}`;
    const userRef = rtdb.ref(`queue/${gradeKey}/users/${userId}`);
    const existingSnap = await userRef.once("value");

    if (existingSnap.exists()) {
        const existing = existingSnap.val();
        if (existing.status === "done") return existing;
        if (existing.position) return existing;
    }

    // 1. Atomically allocate next ticket number in O(1)
    const ticketTx = await rtdb.ref(`queue/${gradeKey}/lastPosition`).transaction((curr) => (curr || 0) + 1);
    const position = ticketTx.snapshot.val();

    // 2. Read or initialize the admission watermark (servingUpTo)
    const servingRef = rtdb.ref(`queue/${gradeKey}/servingUpTo`);
    let servingSnap = await servingRef.once("value");
    let servingUpTo = servingSnap.val();
    if (!servingUpTo || servingUpTo < QUEUE_MAX_ACTIVE) {
        await servingRef.transaction((curr) => Math.max(curr || 0, QUEUE_MAX_ACTIVE));
        servingUpTo = QUEUE_MAX_ACTIVE;
    }

    const status = position <= servingUpTo ? "active" : "waiting";
    const userPayload = {
        position,
        status,
        joinedAt: admin.database.ServerValue.TIMESTAMP,
        grade
    };

    await userRef.set(userPayload);
    return userPayload;
}

async function releaseQueueSlot(userId, grade) {
    const gradeKey = `sessionG${grade}`;
    await Promise.all([
        rtdb.ref(`queue/${gradeKey}/users/${userId}`).remove(),
        // Advance watermark by 1 so the next waiting ticket becomes eligible in O(1)
        rtdb.ref(`queue/${gradeKey}/servingUpTo`).transaction((curr) => Math.max(curr || QUEUE_MAX_ACTIVE, QUEUE_MAX_ACTIVE) + 1)
    ]);
}

function calculateETA(position, currentServing, maxActive = QUEUE_MAX_ACTIVE, avgTime = 5) {
    const effectiveLimit = Math.max(1, Number(maxActive) || QUEUE_MAX_ACTIVE);

    if (position <= effectiveLimit || currentServing < effectiveLimit) {
        return "It's your turn!";
    }

    const peopleAhead = Math.max(0, position - effectiveLimit);

    if (peopleAhead <= 0) return "It's your turn!";

    const batches = Math.ceil(peopleAhead / effectiveLimit);
    return `${batches * avgTime} mins`;
}

function encryptAccessCode(code) {
    if (!code) return null;
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv("aes-256-gcm", ACCESS_CODE_KEY, iv);
    const encrypted = Buffer.concat([cipher.update(code.toUpperCase(), "utf8"), cipher.final()]);
    const authTag = cipher.getAuthTag();
    return `gcm2:${iv.toString("hex")}:${authTag.toString("hex")}:${encrypted.toString("hex")}`;
}

function decryptAccessCode(encryptedCode) {
    if (!encryptedCode || !encryptedCode.includes(":")) return null;
    try {
        if (encryptedCode.startsWith("gcm2:")) {
            const [, ivHex, tagHex, cipherHex] = encryptedCode.split(":");
            if (!ivHex || !tagHex || cipherHex === undefined) return null;
            const decipher = crypto.createDecipheriv("aes-256-gcm", ACCESS_CODE_KEY, Buffer.from(ivHex, "hex"));
            decipher.setAuthTag(Buffer.from(tagHex, "hex"));
            return Buffer.concat([decipher.update(Buffer.from(cipherHex, "hex")), decipher.final()]).toString("utf8");
        }
        // Backward compatibility for legacy gcm: and CBC formats.
        const legacyKey = crypto.createHash("sha256").update(process.env.BACKUP_SECRET || "").digest();
        if (encryptedCode.startsWith("gcm:")) {
            const [, ivHex, tagHex, cipherHex] = encryptedCode.split(":");
            if (!ivHex || !tagHex || cipherHex === undefined) return null;
            const decipher = crypto.createDecipheriv("aes-256-gcm", legacyKey, Buffer.from(ivHex, "hex"));
            decipher.setAuthTag(Buffer.from(tagHex, "hex"));
            return Buffer.concat([decipher.update(Buffer.from(cipherHex, "hex")), decipher.final()]).toString("utf8");
        }
        const [ivHex, encrypted] = encryptedCode.split(":");
        if (!ivHex || encrypted === undefined) return null;
        const decipher = crypto.createDecipheriv("aes-256-cbc", legacyKey, Buffer.from(ivHex, "hex"));
        let decrypted = decipher.update(encrypted, "hex", "utf8");
        decrypted += decipher.final("utf8");
        return decrypted;
    } catch (e) {
        console.error("Failed to decrypt access code:", e.message);
        return null;
    }
}

async function loadVotersStaticCache() {
    if (VotersStaticCache.isLoading) return;
    VotersStaticCache.isLoading = true;

    try {
        console.log('[CACHE] Loading voters static cache from Firestore...');

        const snap = await db.collection("voters").get();

        const voters = [];
        snap.forEach(doc => {
            const v = doc.data();
            const last4 = v.lvnLast4 || (v.lvn ? String(v.lvn).slice(-4) : '????');

            voters.push({
                id: doc.id,
                lvnMasked: `\u2022\u2022\u2022\u2022${last4}`,
                lvnLast4: last4,
                name: v.name || "",
                grade: v.grade || "",
                section: v.section || "",
                codeHash: v.codeHash || null,
                addedAt: v.addedAt ? v.addedAt.toDate().toISOString() : null,
            });
        });

        voters.sort((a, b) => {
            const gDiff = parseInt(a.grade) - parseInt(b.grade);
            if (gDiff !== 0) return gDiff;
            return (a.name || "").localeCompare(b.name || "");
        });

        VotersStaticCache.data = voters;
        VotersStaticCache.lastUpdated = new Date().toISOString();

        console.log(`[CACHE] Voters static cache loaded: ${voters.length} entries`);
    } catch (e) {
        console.error('[CACHE] Failed to load voters static cache:', e);
    } finally {
        VotersStaticCache.isLoading = false;
    }
}

// Invalidate + reload when voter records are added or deleted
async function invalidateVotersCache() {
    VotersStaticCache.data = [];
    VotersStaticCache.lastUpdated = null;
    await loadVotersStaticCache();
}

// Coalesces bursts (each full reload costs one Firestore read per voter).
let voterCacheTimer = null;
function invalidateVotersCacheSoon(delayMs = 20000) {
    if (voterCacheTimer) return;
    voterCacheTimer = setTimeout(async () => {
        voterCacheTimer = null;
        try { await invalidateVotersCache(); } catch (e) { console.error("[CACHE ERROR]", e); }
    }, delayMs);
}

async function updateVoterStatusInRTDB(voterId, { hasVoted, isMissed, integrityStatus }) {
    await rtdb.ref(`voterStatus/${voterId}`).set({
        hasVoted: !!hasVoted,
        isMissed: !!isMissed,
        integrityStatus: integrityStatus || "PENDING",
        updatedAt: coarseMillis() // bucketed: an exact time would match the ballot's createdAt
    });
}

// ============================================
// AI SERVICE AUTHENTICATION - STRICT SECURITY
// ============================================

function timingSafeEqualString(a, b) {
    if (typeof a !== "string" || typeof b !== "string") return false;
    const bufA = Buffer.from(a, "utf8");
    const bufB = Buffer.from(b, "utf8");
    if (bufA.length !== bufB.length) return false;
    return crypto.timingSafeEqual(bufA, bufB);
}

const ALLOWED_AI_ORIGIN_SET = new Set(
    ALLOWED_AI_ORIGINS.map((o) => { try { return new URL(o).origin; } catch { return null; } }).filter(Boolean)
);
function originOf(value) {
    if (!value) return null;
    try { return new URL(value).origin; } catch { return null; }
}

function requireAIServiceOnly(req, res, next) {
    const aiKey = req.headers["x-ai-service-key"];
    // Exact origin match. The old startsWith() accepted https://allowed-site.web.app.evil.com.
    const origin = originOf(req.headers.origin) || originOf(req.headers.referer);
    if (!aiKey || !AI_SERVICE_KEY || !timingSafeEqualString(String(aiKey), String(AI_SERVICE_KEY))) {
        return res.status(401).json({ error: "Invalid or missing AI Service key" });
    }
    const isAllowedOrigin = origin !== null && ALLOWED_AI_ORIGIN_SET.has(origin);
    if (!isAllowedOrigin && process.env.NODE_ENV === "production") {
        console.warn(`[AI AUTH] Blocked request from origin: ${origin}`);
        return res.status(403).json({ error: "Forbidden: Invalid origin" });
    }
    req.user = { uid: "AI_SERVICE", role: "ai_service", isAIService: true };
    next();
}

async function loadAggregateDashboard() {
    try {
        const snap = await db.collection("aggregates")
            .doc("dashboard")
            .get();

        if (!snap.exists) return false;

        const data = snap.data() || {};

        if (!GlobalCache.dashboard) {
            GlobalCache.dashboard = {};
        }

        GlobalCache.dashboard.leaderboard =
            data.leaderboard || {};

        GlobalCache.dashboard.stats =
            data.stats || {};

        return true;

    } catch (e) {
        console.error("Load aggregate failed:", e);
        return false;
    }
}

function removeUndefined(obj) {
    if (Array.isArray(obj)) {
        return obj.map(removeUndefined);
    }

    if (obj && typeof obj === "object") {
        const clean = {};

        for (const key in obj) {
            if (obj[key] !== undefined) {
                clean[key] = removeUndefined(obj[key]);
            }
        }

        return clean;
    }

    return obj;
}

async function saveAggregateDashboard() {
    try {
        if (!GlobalCache?.dashboard) return false;
        const cleanUndefined = (value) => {
            if (Array.isArray(value)) {
                return value
                    .map(cleanUndefined)
                    .filter(v => v !== undefined);
            }

            if (value && typeof value === "object") {
                const obj = {};

                for (const [key, val] of Object.entries(value)) {
                    const cleaned = cleanUndefined(val);

                    if (cleaned !== undefined) {
                        obj[key] = cleaned;
                    }
                }

                return obj;
            }

            return value === undefined ? undefined : value;
        };

        const payload = {
            leaderboard: cleanUndefined(
                GlobalCache.dashboard.leaderboard || {}
            ),

            stats: cleanUndefined(
                GlobalCache.dashboard.stats || {}
            ),

            updatedAt: admin.firestore.FieldValue.serverTimestamp()
        };

        await db.collection("aggregates")
            .doc("dashboard")
            .set(payload, { merge: true });

        return true;

    } catch (e) {
        console.error("Save aggregate failed:", e?.message || e);
        return false;
    }
}

function incrementDashboardMemory(selections, grade) {
    if (!GlobalCache.dashboard?.leaderboard) return;

    for (const [position, raw] of Object.entries(selections || {})) {
        const ids = Array.isArray(raw) ? raw : [raw];

        const list = GlobalCache.dashboard.leaderboard[position];
        if (!Array.isArray(list)) continue;

        for (const id of ids) {
            const row = list.find(x => String(x.id) === String(id));
            if (!row) continue;

            row.votes = (row.votes || 0) + 1;

            const key = `votes_${grade}`;
            row.breakdown[key] = (row.breakdown[key] || 0) + 1;
        }

        list.sort((a, b) => (b.votes || 0) - (a.votes || 0));
    }
}

// --- CONSTANTS ---
const MULTI_POSITIONS = ["rep7", "rep8", "rep9", "rep10", "rep11", "rep12"];

// -- BACKUP (v2) -----------------------------------------------------------
// Authenticated encryption (AES-256-GCM), key derived with scrypt from a dedicated secret, random
// salt per backup. Voter->ballot linkage fields are stripped before encryption.
const BACKUP_STRIP_VOTER_FIELDS = ["lastBallotId", "receipt", "ballotCommit"];

function encryptBackupPayload(raw) {
    const salt = crypto.randomBytes(16);
    const key = crypto.scryptSync(BACKUP_KDF_SECRET, salt, 32);
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
    const ct = Buffer.concat([cipher.update(raw, "utf8"), cipher.final()]);
    return ["v2", salt.toString("base64"), iv.toString("base64"), cipher.getAuthTag().toString("base64"), ct.toString("base64")].join(":");
}

function decryptBackupPayload(jsonData) {
    if (typeof jsonData === "string" && jsonData.startsWith("v2:")) {
        const [, saltB, ivB, tagB, ctB] = jsonData.split(":");
        const key = crypto.scryptSync(BACKUP_KDF_SECRET, Buffer.from(saltB, "base64"), 32);
        const decipher = crypto.createDecipheriv("aes-256-gcm", key, Buffer.from(ivB, "base64"));
        decipher.setAuthTag(Buffer.from(tagB, "base64"));
        return JSON.parse(Buffer.concat([decipher.update(Buffer.from(ctB, "base64")), decipher.final()]).toString("utf8"));
    }
    // Legacy v1 (AES-256-CBC, unauthenticated) - read-only support so old backups remain restorable.
    const key = crypto.createHash("sha256").update(process.env.BACKUP_SECRET).digest();
    const [ivHex, encrypted] = String(jsonData).split(":");
    const decipher = crypto.createDecipheriv("aes-256-cbc", key, Buffer.from(ivHex, "hex"));
    let decrypted = decipher.update(encrypted, "hex", "utf8");
    decrypted += decipher.final("utf8");
    return JSON.parse(decrypted);
}

async function createElectionBackup(db) {
    const [
        votesSnap,
        shardsSnap,
        candidatesSnap,
        resultsSnap,
        aggregatesSnap,
        appConfigSnap,
        adminAuditSnap,
        immutableAuditSnap,
        securityLogsSnap,
        alertLogsSnap,
        systemAlertsSnap,
        settingsSnap
    ] = await Promise.all([
        db.collection("votes").get(),
        db.collection("_meta").get(),
        db.collection("candidates").get(),
        db.collection("results").get(),
        db.collection("aggregates").get(),
        db.collection("app_config").get(),
        db.collection("admin_audit").get(),
        db.collection("immutable_audit").get(),
        db.collection("security_logs").get(),
        db.collection("alert_logs").get(),
        db.collection("system_alerts").get(),
        db.collection("settings").get()
    ]);

    // Data Privacy Act of 2012 (RA 10173): Voter records are intentionally excluded from 30-day backups.
    const votingReceipts = votesSnap.docs.map((d) => {
        const row = { _docId: d.id, ...d.data() };
        delete row.voterId;
        delete row.lvn;
        delete row.hashedLVN;
        return row;
    });

    const telemetrySnapshot = {
        capturedAt: new Date().toISOString(),
        liveSystemStatus: typeof liveSystemStatus !== "undefined" ? liveSystemStatus : null,
        telemetry: typeof telemetry !== "undefined" ? telemetry : null,
        processMemory: process.memoryUsage(),
        uptimeSeconds: process.uptime(),
        databaseEstimations: {
            votesCount: votesSnap.size,
            shardsCount: shardsSnap.size,
            candidatesCount: candidatesSnap.size,
            adminAuditsCount: adminAuditSnap.size,
            immutableAuditsCount: immutableAuditSnap.size,
            securityLogsCount: securityLogsSnap.size,
            alertLogsCount: alertLogsSnap.size,
            systemAlertsCount: systemAlertsSnap.size
        }
    };

    const backup = {
        schemaVersion: 4,
        privacyNotice: "Voters excluded per Data Privacy Act of 2012 (RA 10173)",
        retentionDays: 30,
        timestamp: new Date().toISOString(),
        totalVotes: votesSnap.size,
        votes: votingReceipts,
        votingReceipts: votingReceipts.map((v) => ({
            _docId: v._docId,
            receipt: v.receipt || null,
            shardId: v.shardId || null,
            sequence: v.sequence ?? null,
            hash: v.hash || null,
            prevHash: v.prevHash || null,
            type: v.type || "VOTE",
            timestamp: v.timestamp || v.createdAt || null
        })),
        shards: shardsSnap.docs.map((d) => ({ _docId: d.id, ...d.data() })),
        candidates: candidatesSnap.docs.map((d) => ({ _docId: d.id, ...d.data() })),
        results: resultsSnap.docs.map((d) => ({ _docId: d.id, ...d.data() })),
        aggregates: aggregatesSnap.docs.map((d) => ({ _docId: d.id, ...d.data() })),
        appConfig: appConfigSnap.docs.map((d) => ({ _docId: d.id, ...d.data() })),
        adminAudits: adminAuditSnap.docs.map((d) => ({ _docId: d.id, ...d.data() })),
        immutableAudits: immutableAuditSnap.docs.map((d) => ({ _docId: d.id, ...d.data() })),
        securityLogs: securityLogsSnap.docs.map((d) => ({ _docId: d.id, ...d.data() })),
        alertLogs: alertLogsSnap.docs.map((d) => ({ _docId: d.id, ...d.data() })),
        systemAlerts: systemAlertsSnap.docs.map((d) => ({ _docId: d.id, ...d.data() })),
        settings: settingsSnap.docs.map((d) => ({ _docId: d.id, ...d.data() })),
        telemetryAndCosting: telemetrySnapshot
    };

    const json = encryptBackupPayload(JSON.stringify(backup));
    const hash = crypto.createHash("sha256").update(json).digest("hex");
    return { json, hash };
}

function isR2Configured() {
    return !!(process.env.R2_ACCOUNT_ID && process.env.R2_ACCESS_KEY_ID && process.env.R2_SECRET_ACCESS_KEY && process.env.R2_BUCKET_NAME);
}

function hmacSha256(key, data, encoding) {
    return crypto.createHmac("sha256", key).update(data, "utf8").digest(encoding);
}

function signR2Request({ method, key, body = "", contentType = "application/octet-stream", extraHeaders = {} }) {
    const accountId = String(process.env.R2_ACCOUNT_ID || "").trim();
    const accessKey = String(process.env.R2_ACCESS_KEY_ID || "").trim();
    const secretKey = String(process.env.R2_SECRET_ACCESS_KEY || "").trim();
    const bucket = String(process.env.R2_BUCKET_NAME || "").trim();
    const host = `${accountId}.r2.cloudflarestorage.com`;
    const canonicalUri = `/${encodeURIComponent(bucket)}/${String(key).split("/").map(encodeURIComponent).join("/")}`;
    const now = new Date();
    const amzDate = now.toISOString().replace(/[:-]|\.\d{3}/g, "");
    const dateStamp = amzDate.slice(0, 8);
    const payloadBuf = Buffer.isBuffer(body) ? body : Buffer.from(body || "", "utf8");
    const payloadHash = crypto.createHash("sha256").update(payloadBuf).digest("hex");

    const headers = {
        host,
        "x-amz-content-sha256": payloadHash,
        "x-amz-date": amzDate,
        ...extraHeaders
    };
    if (method === "PUT" || method === "POST") {
        headers["content-type"] = contentType;
        headers["content-length"] = String(payloadBuf.length);
    }

    const sortedKeys = Object.keys(headers).map((k) => k.toLowerCase()).sort();
    const lowerMap = {};
    for (const k of Object.keys(headers)) lowerMap[k.toLowerCase()] = String(headers[k]).trim();
    const canonicalHeaders = sortedKeys.map((k) => `${k}:${lowerMap[k]}\n`).join("");
    const signedHeaders = sortedKeys.join(";");
    const canonicalRequest = [method, canonicalUri, "", canonicalHeaders, signedHeaders, payloadHash].join("\n");
    const credentialScope = `${dateStamp}/auto/s3/aws4_request`;
    const stringToSign = ["AWS4-HMAC-SHA256", amzDate, credentialScope, crypto.createHash("sha256").update(canonicalRequest, "utf8").digest("hex")].join("\n");

    const kDate = hmacSha256("AWS4" + secretKey, dateStamp);
    const kRegion = hmacSha256(kDate, "auto");
    const kService = hmacSha256(kRegion, "s3");
    const kSigning = hmacSha256(kService, "aws4_request");
    const signature = hmacSha256(kSigning, stringToSign, "hex");

    const authHeader = `AWS4-HMAC-SHA256 Credential=${accessKey}/${credentialScope}, SignedHeaders=${signedHeaders}, Signature=${signature}`;
    return {
        url: `https://${host}${canonicalUri}`,
        headers: { ...headers, Authorization: authHeader },
        payloadBuf
    };
}

async function uploadToR2(json, hash, meta = {}) {
    if (!isR2Configured()) {
        throw new Error("Cloudflare R2 is not configured (set R2_ACCOUNT_ID, R2_ACCESS_KEY_ID, R2_SECRET_ACCESS_KEY, R2_BUCKET_NAME).");
    }
    const safeName = String(meta.name || "election-backup").replace(/[^a-zA-Z0-9._-]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 60) || "election-backup";
    const ts = Date.now();
    const key = `archives/${safeName}-${ts}-${String(hash).slice(0, 8)}.enc.json`;
    const bodyBuf = Buffer.from(json, "utf8");
    const contentMd5 = crypto.createHash("md5").update(bodyBuf).digest("base64");
    const baseHeaders = {
        "content-md5": contentMd5,
        "x-amz-meta-sha256": String(hash),
        "x-amz-meta-include": String(meta.include || "Everything")
    };

    const lockEnabled = String(process.env.R2_OBJECT_LOCK_ENABLED || "").toLowerCase() === "true";
    const lockDays = parseInt(process.env.R2_OBJECT_LOCK_DAYS || "0", 10);
    let retainUntil = null;
    const extraHeaders = { ...baseHeaders };
    if (lockEnabled && Number.isFinite(lockDays) && lockDays > 0) {
        const mode = String(process.env.R2_OBJECT_LOCK_MODE || "GOVERNANCE").toUpperCase() === "COMPLIANCE" ? "COMPLIANCE" : "GOVERNANCE";
        retainUntil = new Date(Date.now() + lockDays * 86400000).toISOString();
        extraHeaders["x-amz-object-lock-mode"] = mode;
        extraHeaders["x-amz-object-lock-retain-until-date"] = retainUntil;
    }

    try {
        const signed = signR2Request({ method: "PUT", key, body: bodyBuf, contentType: "application/json", extraHeaders });
        await axios.put(signed.url, signed.payloadBuf, { headers: signed.headers, timeout: 60000, maxBodyLength: Infinity });
    } catch (err) {
        const status = err?.response?.status;
        if (retainUntil && (status === 501 || status === 400)) {
            console.warn("[R2] Object Lock headers rejected (status " + status + "); retrying upload without per-object lock headers.");
            retainUntil = null;
            const signedFallback = signR2Request({ method: "PUT", key, body: bodyBuf, contentType: "application/json", extraHeaders: baseHeaders });
            await axios.put(signedFallback.url, signedFallback.payloadBuf, { headers: signedFallback.headers, timeout: 60000, maxBodyLength: Infinity });
        } else {
            const detail = typeof err?.response?.data === "string" ? err.response.data.match(/<Message>([^<]+)<\/Message>/i)?.[1] : null;
            throw new Error(detail ? `Cloudflare R2 (${status || "error"}): ${detail}` : (err.message || "Failed to upload to Cloudflare R2."));
        }
    }

    return {
        key,
        hash,
        sizeBytes: bodyBuf.length,
        immutable: true,
        retainUntil,
        url: `r2://${process.env.R2_BUCKET_NAME}/${key}`
    };
}

async function downloadFromR2(key) {
    if (!isR2Configured()) {
        throw new Error("Cloudflare R2 is not configured.");
    }
    const signed = signR2Request({ method: "GET", key });
    const res = await axios.get(signed.url, { headers: signed.headers, responseType: "text", timeout: 60000 });
    return res.data;
}

async function uploadToGitHub(json, hash) {
    try {
        if (!process.env.GITHUB_REPO || !process.env.GITHUB_TOKEN) {
            throw new Error("GITHUB_REPO / GITHUB_TOKEN not configured.");
        }
        const headers = {
            Authorization: `Bearer ${process.env.GITHUB_TOKEN}`,
            Accept: "application/vnd.github+json"
        };
        // Refuse to put election data in a public repository (audit B3). One free API call.
        const repoInfo = await axios.get(`https://api.github.com/repos/${process.env.GITHUB_REPO}`, { headers, timeout: 15000 });
        if (repoInfo.data?.private !== true) {
            throw new Error("BACKUP_REPO_NOT_PRIVATE: refusing to upload election data to a public repository.");
        }

        const path = `archives/election-${Date.now()}.json`;
        const res = await axios.put(
            `https://api.github.com/repos/${process.env.GITHUB_REPO}/contents/${path}`,
            {
                message: `Election backup | ${new Date().toISOString()} | Hash: ${hash}`,
                content: Buffer.from(json).toString("base64")
            },
            { headers: { ...headers, "Content-Type": "application/json" }, timeout: 60000, maxBodyLength: Infinity }
        );
        return res.data.content.html_url;
    } catch (e) {
        console.error("GITHUB UPLOAD ERROR:", e.response?.data || e.message);
        throw e;
    }
}

function reviveTimestamps(value) {
    if (Array.isArray(value)) return value.map(reviveTimestamps);
    if (value && typeof value === "object") {
        const keys = Object.keys(value);
        if (keys.length === 2 && typeof value._seconds === "number" && typeof value._nanoseconds === "number") {
            return new admin.firestore.Timestamp(value._seconds, value._nanoseconds);
        }
        const out = {};
        for (const k of keys) out[k] = reviveTimestamps(value[k]);
        return out;
    }
    return value;
}

// Validates the hash chain of a backup in memory, BEFORE anything is deleted.
function verifyBackupVotes(votes) {
    const prev = {};
    const heads = {};
    let invalid = 0;
    const ordered = [...votes].sort((a, b) => Number(a.sequence || 0) - Number(b.sequence || 0));
    for (const v of ordered) {
        const key = v.shardId || "LEGACY_SINGLE_CHAIN";
        const expectedPrev = prev[key] || (v.shardId ? `GENESIS_${v.shardId}` : "GENESIS");
        const payload = v.type === "REVOCATION"
            ? `REVOKE:${v.targetReceipt}:${v.prevHash}`
            : v.receipt + v.prevHash + stableStringify(v.selections || {});
        const expectedHash = crypto.createHash("sha256").update(payload).digest("hex");
        if (v.prevHash !== expectedPrev || v.hash !== expectedHash) invalid++;
        prev[key] = v.hash;
        if (v.shardId) heads[v.shardId] = { hash: v.hash, count: Number(v.sequence || 0) };
    }
    return { valid: invalid === 0, invalid, heads };
}

async function restoreElectionFromBackup(jsonData, providedHash) {
    const actualHash = crypto.createHash("sha256").update(jsonData).digest("hex");
    const a = Buffer.from(actualHash);
    const b = Buffer.from(String(providedHash || ""));
    if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
        throw new Error("BACKUP_INTEGRITY_FAIL: Hash mismatch. Restore aborted.");
    }

    // 1. Decrypt + validate EVERYTHING before touching the database.
    const data = decryptBackupPayload(jsonData);
    if (!Array.isArray(data.votes) || !Array.isArray(data.voters) || !Array.isArray(data.candidates)) {
        throw new Error("BACKUP_INVALID: missing votes/voters/candidates. Restore aborted.");
    }
    const chain = verifyBackupVotes(data.votes);
    if (!chain.valid) {
        throw new Error(`BACKUP_CHAIN_INVALID: ${chain.invalid} broken record(s). Restore aborted.`);
    }
    for (const v of data.voters) if (!v._docId) throw new Error("Voter backup is missing document ID. Restore aborted.");
    for (const v of data.votes) if (!v._docId) throw new Error("Vote backup is missing document ID. Restore aborted.");

    async function commitInChunks(operations) {
        const CHUNK_SIZE = 400;
        for (let i = 0; i < operations.length; i += CHUNK_SIZE) {
            const batch = db.batch();
            operations.slice(i, i + CHUNK_SIZE).forEach(({ ref, doc }) => batch.set(ref, doc));
            await batch.commit();
        }
    }
    const toDoc = (row) => { const { _docId, ...rest } = reviveTimestamps(row); return rest; };

    // 2. Wipe everything the old election state depended on (not just votes/voters).
    for (const name of ["votes", "voters", "candidates", "_meta", "used_nonces", "receipt_recovery", "qr_recoveries", "qr_credentials", "qr_cred_by_voter"]) {
        await deleteCollectionInBatches(db.collection(name), 400);
    }

    // 3. Restore with ORIGINAL document IDs (votes used to get random IDs, orphaning every receipt).
    await commitInChunks(data.voters.map(v => ({ ref: db.collection("voters").doc(v._docId), doc: toDoc(v) })));
    await commitInChunks(data.candidates.map(c => ({ ref: db.collection("candidates").doc(c._docId || c.position), doc: toDoc(c) })));
    await commitInChunks(data.votes.map(v => ({ ref: db.collection("votes").doc(v._docId), doc: toDoc(v) })));

    // 4. Rebuild the chain heads so the next ballot continues the restored chain.
    await commitInChunks(Object.entries(chain.heads).map(([shardId, h]) => ({
        ref: db.collection("_meta").doc(shardId),
        doc: { hash: h.hash, count: h.count, updatedAt: admin.firestore.FieldValue.serverTimestamp() }
    })));

    // 5. Rebuild RTDB voter status + caches.
    const status = {};
    for (const v of data.voters) {
        status[v._docId] = {
            hasVoted: v.hasVoted === true, isMissed: v.isMissed === true,
            integrityStatus: v.hasVoted === true ? "VALID" : "PENDING", updatedAt: coarseMillis()
        };
    }
    await rtdb.ref("voterStatus").set(status);
    await rtdb.ref("activeSessions").remove().catch(() => {});
    VerifiedShardCheckpoints.clear();
    await invalidateVotersCache();
    await refreshLocalCandidates();
    await rebuildAggregates();

    return { voters: data.voters.length, votes: data.votes.length, candidates: data.candidates.length };
}

app.get('/api/firebase-config', (req, res) => {
    res.json({
        projectId: process.env.FIREBASE_PROJECT_ID,
        apiKey: process.env.FIREBASE_API_KEY, // Ensure this maps to the web API key
        authDomain: `${process.env.FIREBASE_PROJECT_ID}.firebaseapp.com`,
        databaseURL: FIREBASE_DATABASE_URL
    });
});

// ============================================
// COMPREHENSIVE ALERT SYSTEM
// ============================================

const ALERT_TYPES = {
    // System-level alerts
    HIGH_LOAD: { type: 'high_load', level: 'major', autoExpire: 5 * 60 * 1000 },
    BACKUP_CREATED: { type: 'backup', level: 'minor', autoExpire: 24 * 60 * 60 * 1000 },

    // Candidate-related alerts
    CANDIDATE_SYNC_NEEDED: { type: 'candidate_sync', level: 'minor', autoExpire: null },

    // Security alerts
    TAMPER_DETECTED: { type: 'tamper', level: 'critical', autoExpire: null },

    // Data integrity alerts
    VOTE_INTEGRITY: { type: 'vote_integrity', level: 'critical', autoExpire: null },

    // API/Backend errors
    DATABASE_ERROR: { type: 'database_error', level: 'critical', autoExpire: null },
    FIREBASE_ERROR: { type: 'firebase_error', level: 'critical', autoExpire: null },
    ELECTION_DATA_DELETED: { type: 'election_deleted', level: 'major', autoExpire: null },

    // Election status alerts
    SESSION_TIMEOUT: { type: 'session_timeout', level: 'minor', autoExpire: null }
};

// Fix instructions for each alert type
const ALERT_FIX_INSTRUCTIONS = {
    candidate_sync: {
        fixSteps: [
            "Navigate to Settings tab",
            "Click 'Publish Candidates' button",
            "Verify candidates appear on voting page"
        ],
        developerFix: false,
        contactMessage: null
    },
    candidate_publish_failed: {
        fixSteps: [
            "Check internet connection",
            "Try publishing again",
            "Check server logs for errors"
        ],
        developerFix: false,
        contactMessage: null
    },
    tamper: {
        fixSteps: [
            "DO NOT proceed with election",
            "Document the issue",
            "Contact developer immediately"
        ],
        developerFix: true,
        contactMessage: "CRITICAL SECURITY ALERT: Potential vote tampering detected. STOP all election activities and contact developer IMMEDIATELY."
    },
    vote_integrity: {
        fixSteps: [
            "STOP election immediately",
            "Run 'Re-Tally Votes'",
            "Contact developer if issue persists"
        ],
        developerFix: true,
        contactMessage: "CRITICAL: Vote integrity check failed. There might be some issues on votes, follow the instructions and contact developer if the issue still persist."
    },
    database_error: {
        fixSteps: [
            "Check Firebase connection",
            "Verify database permissions",
            "Restart server if needed"
        ],
        developerFix: true,
        contactMessage: "CRITICAL: Database connection failed. Contact developer immediately."
    },
    firebase_error: {
        fixSteps: [
            "Check Firebase console for outages",
            "Verify service account credentials",
            "Check Firebase project status"
        ],
        developerFix: true,
        contactMessage: "CRITICAL: Firebase service error. Contact developer immediately."
    },
    high_load: {
        fixSteps: [
            "Monitor active users in real-time",
            "If users exceed 300, prepare queue system",
            "Activate Queue System to control traffic"
        ],
        developerFix: false,
        contactMessage: null,
        action: "activate_queue"
    },
    backup: {
        fixSteps: [
            "Verify backup was created successfully",
            "Check backup archive link",
            "No action needed - informational only"
        ],
        developerFix: false,
        contactMessage: null
    },
    election_paused: {
        fixSteps: [
            "Toggle election status to LIVE when ready",
            "Verify voters can access the system"
        ],
        developerFix: false,
        contactMessage: null
    },
    session_timeout: {
        fixSteps: [
            "Login again to continue",
            "Check session timer settings"
        ],
        developerFix: false,
        contactMessage: null
    },
    election_deleted: {
        fixSteps: [
            "Access the backup archive using the provided link",
            "Navigate to System Log panel",
            "Enter restore command: /restore {archive_link}"
        ],
        developerFix: false,
        contactMessage: null
    }
};

class AlertManager {
    constructor() {
        this.activeAlerts = new Map();
        this.alertLogs = [];
        this.maxLogEntries = 100;
        this.activeTypes = new Set();
        this.lastCandidateCheck = 0;
    }

    async createAlert(type, level, title, message, meta = {}, expiresInMs = null) {
        if (!this.lastAlertTime) this.lastAlertTime = {};

        const now = Date.now();
        if (this.lastAlertTime[type] && now - this.lastAlertTime[type] < 10000) {
            return null;
        }
        this.lastAlertTime[type] = now;
        try {
            // Check if similar alert already exists (prevent duplicates)
            const alertRef = db.collection("system_alerts").doc(type);
            if (this.activeTypes.has(type)) {
                return null;
            }

            const alertData = {
                type,
                level,
                title,
                message,
                meta: meta || {},
                createdAt: admin.firestore.FieldValue.serverTimestamp(),
                updatedAt: admin.firestore.FieldValue.serverTimestamp(),
                active: true,
                dismissed: false,
                dismissedAt: null,
                dismissedBy: null,
                occurrenceCount: 1,
                acknowledged: false,
                fixInstructions: ALERT_FIX_INSTRUCTIONS[type] || null
            };

            if (expiresInMs) {
                alertData.expiresAt = admin.firestore.Timestamp.fromMillis(Date.now() + expiresInMs);
            }

            await alertRef.set(alertData);
            this.activeTypes.add(type);
            const docRef = alertRef;

            // Cache the alert
            this.activeAlerts.set(docRef.id, { ...alertData, id: docRef.id });

            console.log(`[ALERT] Created: ${type} - ${title}`);
            return docRef.id;
        } catch (e) {
            console.error("[ALERT ERROR] Failed to create alert:", e);
            return null;
        }
    }

    async detectSystemHealth() {
        let critical = 0;
        let warnings = 0;

        // null = "not measured". These used to be hard-coded true, i.e. fabricated verification results.
        const indicators = {
            database: true,
            auth: true,
            voteChain: lastIntegrityResult ? lastIntegrityResult.valid : null,
            antiMultipleVote: null,
            tamperDetection: lastIntegrityResult ? lastIntegrityResult.valid : null,
            replayProtection: null,
            backups: null,
            anomalyDetection: null,
            tallyVerification: lastAggregateCheck ? lastAggregateCheck.valid : null,
            voteConsistency: lastAggregateCheck ? lastAggregateCheck.valid : null
        };

        try {
            // 🔍 1. DATABASE LATENCY CHECK
            const start = Date.now();
            await db.collection("settings").doc("config").get();
            const latency = Date.now() - start;

            if (latency > 1000) {
                warnings++;
                indicators.database = false;

                await this.createAlert(
                    'api_error',
                    'major',
                    'Slow Database Response',
                    `Database response time is ${latency}ms.`,
                    { latency },
                    10 * 60 * 1000
                );
            } else {
                await this.clearResolvedAlerts('api_error');
            }

            // 🔍 2. DATABASE READ TEST
            const testSnap = await db.collection("candidates").limit(1).get();
            if (testSnap.empty) {
                critical++;
                indicators.database = false;

                await this.createAlert(
                    'database_error',
                    'critical',
                    'Database Read Failure',
                    'Candidates collection is empty or inaccessible.',
                    {},
                    null
                );
            }

            // 🔍 3. ENV CHECK
            const requiredEnv = [
                'FIREBASE_PROJECT_ID',
                'FIREBASE_CLIENT_EMAIL',
                'FIREBASE_PRIVATE_KEY',
                'JWT_SECRET',
                'ADMIN_KEY'
            ];

            const missingEnv = requiredEnv.filter(key => !process.env[key]);

            if (missingEnv.length > 0) {
                critical++;
                indicators.auth = false;

                await this.createAlert(
                    'env_error',
                    'critical',
                    'Environment Configuration Error',
                    `Missing: ${missingEnv.join(', ')}`,
                    { missingEnv },
                    null
                );
            } else {
                await this.clearResolvedAlerts('env_error');
            }

            // 4. HASH CHAIN STATUS - taken from the last REAL verification (monitorIntegrity), never assumed.
            //    The sharded flow never writes the legacy _meta/chain_head, so checking it always failed.
            let hashStatus = "not measured";
            let anomalies = 0;
            if (lastIntegrityResult) {
                if (lastIntegrityResult.valid) {
                    hashStatus = "verified";
                } else {
                    hashStatus = "broken";
                    anomalies++;
                    critical++;
                    indicators.voteChain = false;
                }
            }

            // 🔍 5. FINAL STATUS DECISION
            let overallStatus = "ACTIVE";
            if (critical > 0) overallStatus = "CRITICAL";
            else if (warnings > 0) overallStatus = "WARNING";

            return {
                success: true,

                // 🔥 REQUIRED FOR PDF PAGE 7
                status: overallStatus,
                trust:
                    critical > 0 ? "cannot" :
                        (warnings > 0 || !lastIntegrityResult) ? "can be" : "can",

                hashStatus,
                anomalies,

                // counts
                critical,
                warnings,

                // 🔥 REQUIRED FOR LIVE UI
                indicators,

                // timestamps
                lastCheckScan: new Date().toLocaleString()
            };

        } catch (e) {
            await this.createAlert(
                'firebase_error',
                'critical',
                'Firebase Connection Failed',
                `Unable to connect: ${e.message}`,
                { error: e.message },
                null
            );

            return {
                success: false,
                status: "CRITICAL",
                trust: "cannot",
                error: e.message,
                critical: 1,
                warnings: 0,
                indicators: {},
                lastCheckScan: new Date().toLocaleString()
            };
        }
    }

    async dismissAlert(alertId, adminId = 'system', actorRole = 'system') {
        try {
            const alertRef = db.collection("system_alerts").doc(alertId);
            const alertDoc = await alertRef.get();

            if (!alertDoc.exists) {
                return { success: false, error: 'Alert not found' };
            }

            const alertData = alertDoc.data();

            if (alertData.level === 'critical' && actorRole !== 'system' && actorRole !== 'superadmin') {
                return { success: false, error: 'Critical alerts can only be dismissed by a superadmin after investigation.' };
            }

            // Move to alert logs
            const logEntry = {
                ...alertData,
                originalAlertId: alertId,
                dismissedAt: admin.firestore.FieldValue.serverTimestamp(),
                dismissedBy: adminId,
                loggedAt: admin.firestore.FieldValue.serverTimestamp()
            };

            await db.collection("alert_logs").add(logEntry);

            // Mark as dismissed (but keep for tracking)
            await alertRef.update({
                active: false,
                dismissed: true,
                dismissedAt: admin.firestore.FieldValue.serverTimestamp(),
                dismissedBy: adminId
            });

            // Remove from cache
            this.activeAlerts.delete(alertId);

            console.log(`[ALERT] Dismissed: ${alertId} by ${adminId}`);
            this.activeTypes.delete(alertData.type);
            return { success: true };
        } catch (e) {
            console.error("[ALERT ERROR] Failed to dismiss alert:", e);
            return { success: false, error: e.message };
        }
    }

    async acknowledgeAlert(alertId) {
        try {
            await db.collection("system_alerts").doc(alertId).update({
                acknowledged: true,
                acknowledgedAt: admin.firestore.FieldValue.serverTimestamp()
            });
            return { success: true };
        } catch (e) {
            return { success: false, error: e.message };
        }
    }

    async clearResolvedAlerts(type) {
        // Clear alerts of a specific type when the issue is resolved
        try {
            const snapshot = await db.collection("system_alerts")
                .where("type", "==", type)
                .where("active", "==", true)
                .get();

            const batch = db.batch();
            snapshot.docs.forEach(doc => {
                batch.update(doc.ref, {
                    active: false,
                    resolved: true,
                    resolvedAt: admin.firestore.FieldValue.serverTimestamp(),
                    resolutionType: 'auto'
                });
            });

            if (snapshot.size > 0) {
                await batch.commit();
                this.activeTypes.delete(type);
                console.log(`[ALERT] Cleared ${snapshot.size} resolved alerts of type: ${type}`);
            }

            return { success: true, cleared: snapshot.size };
        } catch (e) {
            console.error("[ALERT ERROR] Failed to clear resolved alerts:", e);
            return { success: false, error: e.message };
        }
    }

    async getActiveAlerts() {
        try {
            const now = admin.firestore.Timestamp.now();
            const snapshot = await db.collection("system_alerts")
                .where("active", "==", true)
                .orderBy("createdAt", "desc")
                .get();

            const alerts = [];
            if (alerts.length > 20) {
                return alerts.slice(0, 20);
            }
            snapshot.forEach(doc => {
                const data = doc.data();
                alerts.push({ id: doc.id, ...data });
            });

            const priority = {
                critical: 4,
                major: 3,
                minor: 2,
                normal: 1
            };

            alerts.sort((a, b) => {
                if (priority[b.level] !== priority[a.level]) {
                    return priority[b.level] - priority[a.level];
                }
                return (b.createdAt?.toMillis?.() || 0) - (a.createdAt?.toMillis?.() || 0);
            });

            return alerts;
        } catch (e) {
            console.error("[ALERT ERROR] Failed to get active alerts:", e);
            return [];
        }
    }

    async getAlertLogs(limit = 50) {
        try {
            const snapshot = await db.collection("alert_logs")
                .orderBy("loggedAt", "desc")
                .limit(limit)
                .get();

            return snapshot.docs.map(doc => ({ id: doc.id, ...doc.data() }));
        } catch (e) {
            console.error("[ALERT ERROR] Failed to get alert logs:", e);
            return [];
        }
    }

    async expireAlert(alertId) {
        try {
            await db.collection("system_alerts").doc(alertId).update({
                active: false,
                expired: true,
                expiredAt: admin.firestore.FieldValue.serverTimestamp()
            });
            this.activeAlerts.delete(alertId);
        } catch (e) {
            console.error("[ALERT ERROR] Failed to expire alert:", e);
        }
    }

    // Comprehensive error detection methods
    async detectCandidatesStatus() {
        if (this.lastCandidateCheck && Date.now() - this.lastCandidateCheck < 60000) {
            return;
        }
        this.lastCandidateCheck = Date.now();
        try {
            const candidatesSnap = await db.collection("candidates").get();
            let totalCandidates = 0;
            candidatesSnap.forEach(doc => {
                const opts = doc.data().options || [];
                totalCandidates += opts.length;
            });

            // Check if candidates need publishing
            const staticDoc = await db.collection("app_config").doc("candidates_static").get();
            if (staticDoc.exists) {
                const staticData = staticDoc.data();
                const lastUpdated = staticData.lastUpdated;

                // Check if source candidates were updated after last publish
                let sourceUpdated = false;

                candidatesSnap.forEach(doc => {
                    const rawOptions = doc.data().options;
                    const opts = Array.isArray(rawOptions) ? rawOptions : [];

                    opts.forEach(c => {
                        if (!lastUpdated) {
                            sourceUpdated = true;
                            return;
                        }

                        if (c.addedAt) {
                            const addedTime = c.addedAt.toMillis
                                ? c.addedAt.toMillis()
                                : new Date(c.addedAt).getTime();

                            const publishTime = lastUpdated.toMillis
                                ? lastUpdated.toMillis()
                                : new Date(lastUpdated).getTime();

                            if (addedTime > publishTime) {
                                sourceUpdated = true;
                            }
                        } else {
                            sourceUpdated = true;
                        }
                    });
                });

                if (sourceUpdated) {
                    const existing = await db.collection("system_alerts").doc("candidate_sync").get();

                    if (!existing.exists || !existing.data().active) {
                        await this.createAlert(
                            'candidate_sync',
                            'minor',
                            'Candidates Update Needed',
                            'New candidates have been added but not yet published to the voting system.',
                            {},
                            null
                        );
                    }
                } else {
                    // Clear the sync needed alert if candidates are now synced
                    await this.clearResolvedAlerts('candidate_sync');
                }
            }

            console.log("Running candidate detection...");

            return { success: true, totalCandidates };
        } catch (e) {
            console.error("[ALERT] Candidate detection error:", e);
            await this.createAlert(
                'database_error',
                'critical',
                'Database Error',
                `Failed to check candidates status: ${e.message}`,
                { error: e.message },
                null
            );
            return { success: false, error: e.message };
        }
    }

    async detectVoteIntegrity() {
        try {
            // ✅ Cooldown (prevent spam execution)
            if (this.lastIntegrityCheck && Date.now() - this.lastIntegrityCheck < 90000) {
                return { skipped: true, reason: "Cooldown active" };
            }
            this.lastIntegrityCheck = Date.now();

            // ✅ Fetch votes ONCE (reuse everywhere)
            const votesSnap = await db.collection("votes")
                .orderBy("createdAt", "asc")
                .get();

            // 🔴 No votes check
            if (votesSnap.empty) {
                await this.createAlert(
                    'vote_integrity',
                    'major',
                    'No Votes Found',
                    'No votes recorded in the system.',
                    {},
                    null
                );
            }

            // ✅ Reuse snapshot (NO second read)
            const chainInfo = await verifyHashChain(votesSnap);

            if (!chainInfo.valid) {
                await this.createAlert(
                    'vote_integrity',
                    'critical',
                    'Vote Integrity Compromised',
                    `Hash chain verification failed. ${chainInfo.invalidCount} invalid vote(s) detected.`,
                    chainInfo,
                    null
                );
            } else {
                await this.clearResolvedAlerts('vote_integrity');
            }

            // =========================================
            // ✅ COUNT() instead of full voters scan
            // =========================================
            const [voteCountSnap, voterCountSnap] = await Promise.all([
                db.collection("votes").count().get(),
                db.collection("voters").where("hasVoted", "==", true).count().get()
            ]);

            const totalVotes = voteCountSnap.data().count;
            const totalVoters = voterCountSnap.data().count;

            // =========================================
            // ⚠️ Orphan check (still needs receipts)
            // =========================================
            // NOTE: This is the ONLY remaining heavy read (can be optimized later)
            const votersSnap = await db.collection("voters")
                .where("hasVoted", "==", true)
                .get();

            const validReceipts = new Set();
            votersSnap.forEach(doc => {
                const v = doc.data();
                if (v.receipt) validReceipts.add(v.receipt);
            });

            let orphanedCount = 0;

            for (const doc of votesSnap.docs) {
                const vote = doc.data();

                if (!vote.receipt || !validReceipts.has(vote.receipt)) {
                    orphanedCount++;
                }
            }

            // =========================================
            // ✅ Count-based mismatch check (CHEAP)
            // =========================================
            if (totalVotes > totalVoters) {
                await this.createAlert(
                    'vote_integrity',
                    'critical',
                    'Vote Count Mismatch',
                    'Votes exceed number of voters. Consider re-tallying the election results.',
                    {
                        votes: totalVotes,
                        voters: totalVoters
                    },
                    null
                );
            } else {
                await this.clearResolvedAlerts('vote_integrity');
            }

            console.log("Integrity check completed");

            return {
                success: true,
                chainValid: chainInfo.valid,
                orphanedCount,
                totalVotes,
                totalVoters
            };

        } catch (e) {
            console.error("[ALERT] Vote integrity detection error:", e);
            return { success: false, error: e.message };
        }
    }
}

const alertManager = new AlertManager();

// Legacy function for backward compatibility
async function createAlert(type, level, title, message, meta = {}, expiresInMs = null) {
    return alertManager.createAlert(type, level, title, message, meta, expiresInMs);
}

async function getActiveSessionCountAndPrune() {
    const snap = await rtdb.ref("activeSessions").once("value");
    if (!snap.exists()) return 0;

    const now = Date.now();
    const SESSION_TTL_MS = 15 * 60 * 1000; // 15 minutes max active session
    const sessions = snap.val() || {};
    const expiredUpdates = {};
    let activeCount = 0;

    for (const [uid, data] of Object.entries(sessions)) {
        const startedAt = Number(data?.startedAt || data?.createdAt || data?.lastSeenAt || now);
        if (now - startedAt > SESSION_TTL_MS) {
            expiredUpdates[uid] = null; // Prune stale session
        } else {
            activeCount++;
        }
    }

    if (Object.keys(expiredUpdates).length > 0) {
        await rtdb.ref("activeSessions").update(expiredUpdates).catch(() => {});
    }
    return activeCount;
}

async function getActiveSessionCount() {
    return getActiveSessionCountAndPrune();
}

let lastLoadState = null;

setInterval(async () => {
    try {
        const count = await getActiveSessionCount();

        let currentState = "normal";

        if (count >= 800) {
            currentState = "degraded";

            if (lastLoadState !== currentState) {
                await alertManager.createAlert(
                    "high_load",
                    "critical",
                    "Degraded performance",
                    `The system has exceeded the defined threshold of ${count} concurrent active sessions, resulting in degraded application performance. The automatic queue is NOT switched on by this alert: enable the voter queue from the admin session settings if latency keeps rising.`,
                    { count }
                );
            }

        } else if (count >= 500) {
            currentState = "critical";

            if (lastLoadState !== currentState) {
                await alertManager.createAlert(
                    "high_load",
                    "critical",
                    "Critical Load",
                    `Active sessions have reached critically ${count} users. Current load levels may lead to degraded latency and performance.`,
                    { count }
                );
            }

        } else if (count >= 300) {
            currentState = "high";

            if (lastLoadState !== currentState) {
                await alertManager.createAlert(
                    "high_load",
                    "major",
                    "High Load",
                    `Active sessions have reached ${count}. Current load levels may lead to degraded latency and performance.`,
                    { count }
                );
            }

        } else {
            currentState = "normal";

            if (lastLoadState !== currentState) {
                await alertManager.clearResolvedAlerts("high_load");
            }
        }

        lastLoadState = currentState;

    } catch (e) {
        console.error("Active session monitor error:", e);
    }
}, 15000);

// Initial system health check
setTimeout(async () => {
    await alertManager.detectSystemHealth();
}, 5000);

// --- SECURITY: JWT SECRET ---
const SECRET = process.env.JWT_SECRET;
if (!SECRET) {
    throw new Error("JWT_SECRET environment variable is required");
}

// --- SECURITY: ADMIN KEY ---
const ADMIN_KEY = process.env.ADMIN_KEY;
if (!ADMIN_KEY) {
    throw new Error("ADMIN_KEY environment variable is required");
}

// --- SECURITY: NONCE GENERATOR FOR CSP ---
function generateNonce() {
    const raw = crypto.randomBytes(16).toString('base64');
    const window = Math.floor(Date.now() / (5 * 60 * 1000));
    const sig = crypto.createHmac('sha256', CSP_NONCE_KEY)
        .update(`${raw}:${window}`)
        .digest('base64url');
    return `${raw}.${sig}`;
}

function verifyNonce(nonce) {
    if (!nonce || !nonce.includes('.')) return false;
    const [raw, sig] = nonce.split('.');
    const now = Math.floor(Date.now() / (5 * 60 * 1000));
    for (const w of [now, now - 1]) {
        const expected = crypto.createHmac('sha256', CSP_NONCE_KEY)
            .update(`${raw}:${w}`)
            .digest('base64url');
        try {
            if (crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(expected))) return true;
        } catch { }
    }
    return false;
}

// --- SECURITY: ENHANCED INPUT SANITIZATION ---
const window = new JSDOM('').window;
const DOMPurify = createDOMPurify(window);

function sanitizeHtml(input) {
    if (typeof input !== 'string') return '';
    return DOMPurify.sanitize(input, {
        ALLOWED_TAGS: [],
        ALLOWED_ATTR: [],
        KEEP_CONTENT: true
    });
}

function sanitizeInput(input) {
    if (typeof input !== 'string') return '';
    let cleaned = sanitizeHtml(input);
    cleaned = cleaned
        .replace(/[<>]/g, '')
        .replace(/javascript:/gi, '')
        .replace(/data:/gi, '')
        .replace(/vbscript:/gi, '')
        .replace(/on\w+\s*=/gi, '')
        .replace(/&#x0*[0-9a-f]+;/gi, '')
        .replace(/&#0*[0-9]+;/g, '')
        .replace(/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/g, '')
        .trim();
    return cleaned;
}

function sanitizeObjectEnhanced(obj) {
    if (typeof obj === 'string') return sanitizeInput(obj);
    if (Array.isArray(obj)) return obj.map(sanitizeObjectEnhanced);
    if (obj && typeof obj === 'object') {
        const sanitized = {};
        for (const [key, value] of Object.entries(obj)) {
            const safeKey = sanitizeInput(key).replace(/__proto__|constructor|prototype/g, '');
            sanitized[safeKey] = sanitizeObjectEnhanced(value);
        }
        return sanitized;
    }
    return obj;
}

// --- SECURITY: PER-USER (LVN) BRUTE FORCE PROTECTION ---
const USER_LOCK_ATTEMPTS = 5;
const USER_LOCK_DURATION_MS = 10 * 60 * 1000; // short on purpose: a long lock lets an attacker lock students out mid-election
const failedLogins = new Map(); // hashedLVN -> { count, firstAt, lockedUntil }  (in memory: zero DB cost)

function getLoginLock(hashedLVN) {
    const rec = failedLogins.get(hashedLVN);
    if (rec && rec.lockedUntil && rec.lockedUntil > Date.now()) return rec.lockedUntil;
    return 0;
}
// Counted for unknown LVNs too, so a lock does not reveal whether an LVN exists.
function recordFailedLogin(hashedLVN) {
    const now = Date.now();
    let rec = failedLogins.get(hashedLVN);
    if (!rec || now - rec.firstAt > 15 * 60 * 1000) rec = { count: 0, firstAt: now, lockedUntil: 0 };
    rec.count++;
    if (rec.count >= USER_LOCK_ATTEMPTS) rec.lockedUntil = now + USER_LOCK_DURATION_MS;
    failedLogins.set(hashedLVN, rec);
    if (failedLogins.size > 50000) failedLogins.clear(); // hard memory cap
}
function clearFailedLogin(hashedLVN) { failedLogins.delete(hashedLVN); }
setInterval(() => {
    const now = Date.now();
    for (const [k, v] of failedLogins) {
        if ((!v.lockedUntil || v.lockedUntil < now) && now - v.firstAt > 15 * 60 * 1000) failedLogins.delete(k);
    }
}, 5 * 60 * 1000).unref();

// --- SECURITY: HASH FUNCTION FOR LVN ENCRYPTION ---
const LVN_SECRET = process.env.LVN_SECRET;
if (!LVN_SECRET) throw new Error("LVN_SECRET environment variable is required");

function hashLVN(lvn) {
    return crypto.createHmac("sha256", LVN_SECRET)
        .update(String(lvn).trim().toUpperCase())
        .digest("hex");
}

const _LVN_ENC_KEY = crypto.scryptSync(
    LVN_ENCRYPTION_KEY,
    'e-boto-lvn-enc-salt-v1',
    32
);

function encryptLVN(lvn) {
    if (!lvn) return null;
    try {
        const iv = crypto.randomBytes(12);
        const cipher = crypto.createCipheriv('aes-256-gcm', _LVN_ENC_KEY, iv);
        const ciphertext = Buffer.concat([
            cipher.update(String(lvn).trim(), 'utf8'),
            cipher.final()
        ]);
        const authTag = cipher.getAuthTag();
        return [
            iv.toString('hex'),
            authTag.toString('hex'),
            ciphertext.toString('hex')
        ].join(':');
    } catch (e) {
        console.error('[LVN ENCRYPT] Failed:', e.message);
        return null;
    }
}

function decryptLVN(encryptedBlob) {
    if (!encryptedBlob || typeof encryptedBlob !== 'string') return null;
    try {
        const parts = encryptedBlob.split(':');
        if (parts.length !== 3) return null;
        const [ivHex, authTagHex, ciphertextHex] = parts;
        const iv = Buffer.from(ivHex, 'hex');
        const authTag = Buffer.from(authTagHex, 'hex');
        const ciphertext = Buffer.from(ciphertextHex, 'hex');
        if (iv.length !== 12 || authTag.length !== 16) return null;
        const decipher = crypto.createDecipheriv('aes-256-gcm', _LVN_ENC_KEY, iv);
        decipher.setAuthTag(authTag);
        const plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
        return plaintext.toString('utf8');
    } catch (e) {
        return null;
    }
}

// --- GRADE-LEVEL REP VOTING RULE ---
function getAllowedRepPositionForGrade(grade) {
    const g = parseInt(String(grade), 10);
    if (!Number.isFinite(g)) return null;
    if (g >= 7 && g <= 11) return `rep${g + 1}`;
    return null;
}

function buildAllowedPositionsForGrade(grade) {
    const allowedRep = getAllowedRepPositionForGrade(grade);
    return { allowedRep, isAllowed: (pos) => (!MULTI_POSITIONS.includes(pos) || (allowedRep && pos === allowedRep)) };
}

// --- SECURITY: MOBILE DEVICE ENFORCEMENT ---
function isMobileDevice(req) {
    const userAgent = req.headers['user-agent'] || '';
    const mobileRegex = /Android|webOS|iPhone|iPad|iPod|BlackBerry|IEMobile|Opera Mini|Mobile|mobile|CriOS/i;
    return mobileRegex.test(userAgent);
}

function requireMobile(req, res, next) {
    const isDev = req.headers['x-dev-mode'] === 'true' && process.env.NODE_ENV === 'development';
    if (isDev) return next();

    if (!isMobileDevice(req)) {
        logSecurityEvent("DESKTOP_ACCESS_BLOCKED", req, { userAgent: req.headers['user-agent'] });
        return res.status(403).json({
            error: "Access Denied: This endpoint is only accessible from mobile devices."
        });
    }
    next();
}

// --- RATE LIMITERS ---
const loginLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    max: 15,
    keyGenerator: (req) => `${getClientIp(req)}:${String(req.body?.lvn || "anon").trim().slice(-6)}`,
    message: { error: "Too many login attempts for this LVN. Please try again in 15 minutes." },
    standardHeaders: true,
    legacyHeaders: false
});

// Counts only FAILED logins per IP (changing the LVN no longer gives a fresh bucket).
// Generous because a whole school may share one NAT address.
const loginFailLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    max: 80,
    skipSuccessfulRequests: true,
    keyGenerator: (req) => `fail:${getClientIp(req)}`,
    message: { error: "Too many failed login attempts from this network. Please try again later." },
    standardHeaders: true,
    legacyHeaders: false
});

const aiMutationLimiter = rateLimit({
    windowMs: 60 * 60 * 1000,
    max: 20,
    keyGenerator: (req) => `ai:${getClientIp(req)}`,
    message: { error: "Too many requests." },
    standardHeaders: true,
    legacyHeaders: false
});

const publicReadLimiter = rateLimit({
    windowMs: 60 * 1000,
    max: 20,
    keyGenerator: (req) => `pub:${getClientIp(req)}`,
    message: { error: "Too many requests. Please slow down." },
    standardHeaders: true,
    legacyHeaders: false
});

const voteLimiter = rateLimit({
    windowMs: 60 * 1000,
    max: 10,
    keyGenerator: (req) => req.user?.uid || getClientIp(req),
    message: { error: "Too many vote submission attempts. Please wait a moment." },
    standardHeaders: true,
    legacyHeaders: false
});

const adminLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    max: 4500,
    message: { error: "Too many admin requests. Please try again later." },
    standardHeaders: true,
    legacyHeaders: false
});

const revealLvnLimiter = rateLimit({
    windowMs: 60 * 1000,     // 1 minute window
    max: 10,                  // max 20 reveals/min per IP (rare, on-demand use only)
    message: { error: "Too many LVN reveal requests. Please slow down." },
    standardHeaders: true,
    legacyHeaders: false,
    keyGenerator: (req) => getClientIp(req),
});

const adminLoginLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    max: 5,
    message: { error: "Too many login attempts. Please try again later." },
});

const submitReviewLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    max: 10,
    message: { error: "Too many submission attempts. Please wait." },
});

const submissionLimiter = rateLimit({
    windowMs: 48 * 60 * 60 * 1000,
    max: 1,
    message: { error: "Limit reached... if you have something to change, please contact an administrator." },
    standardHeaders: true,
    legacyHeaders: false,
});

// --- HELPERS ---
async function deleteCollectionInBatches(collectionRef, batchSize = 500) {
    while (true) {
        const snapshot = await collectionRef.limit(batchSize).get();
        if (snapshot.empty) break;
        const batch = db.batch();
        snapshot.docs.forEach((doc) => batch.delete(doc.ref));
        await batch.commit();
    }
}

const GlobalCache = {
    candidates: {},
    dashboard: {
        isLive: false,
        stats: { total: 0, voted: 0, percentage: 0, grades: {} },
        leaderboard: {},
    },
    timestamps: {
        candidates: "Not yet loaded",
        results: "Not yet loaded",
    },
};

const ALL_POSITIONS = [
    "president", "vp", "secretary", "treasurer", "auditor",
    "pio", "protocol", "rep7", "rep8", "rep9", "rep10", "rep11", "rep12",
];

// --- SECURITY LOGGING ---
async function logSecurityEvent(type, req, meta = {}) {
    try {
        await db.collection("security_logs").add({
            type: type,
            ip: req.ip || "Unknown",
            userAgent: req.headers["user-agent"] || "Unknown",
            timestamp: admin.firestore.FieldValue.serverTimestamp(),
            meta: meta && typeof meta === "object" ? meta : { value: meta },
        });
    } catch (e) { }
}


async function checkAbuse(ip) {
    try {
        const logs = await db.collection("security_logs")
            .where("ip", "==", ip)
            .where("timestamp", ">", admin.firestore.Timestamp.fromMillis(Date.now() - 60000))
            .limit(12)
            .get();

        if (logs.size > 10) {
            await db.collection("security_logs").add({
                type: "POTENTIAL_ABUSE",
                ip: ip,
                timestamp: admin.firestore.FieldValue.serverTimestamp(),
                eventCount: logs.size
            });
            return true;
        }
        return false;
    } catch (e) {
        return false;
    }
}

async function logAdminAction(req, action, meta = {}) {
    try {
        const u = req.user || {};
        await db.collection("admin_audit").add({
            action: String(action || "UNKNOWN"),
            adminId: u.uid || null,
            adminEmail: u.email || null,
            path: req.originalUrl || null,
            method: req.method || null,
            ip: req.ip || null,
            userAgent: req.headers["user-agent"] || null,
            meta: meta && typeof meta === "object" ? meta : { value: meta },
            createdAt: admin.firestore.FieldValue.serverTimestamp(),
        });
    } catch (e) { }
}


// 1. Log every admin data mutation with before/after state
async function logDataMutation(req, collection, docId, before, after) {
    await db.collection("admin_audit").add({
        action: "DATA_MUTATION",
        collection, docId,
        before: JSON.stringify(before),
        after: JSON.stringify(after),
        adminEmail: req.user?.email,
        ip: req.ip,
        createdAt: admin.firestore.FieldValue.serverTimestamp()
    });
}

// --- CANDIDATE & RESULTS FUNCTIONS ---
async function getOrGenerateCode(type, key) {
    const registryRef = db.collection("settings").doc("meta_registry");
    return await db.runTransaction(async (t) => {
        const doc = await t.get(registryRef);
        let data = doc.exists ? doc.data() : {};
        if (!data.grades) data.grades = {};
        if (!data.sections) data.sections = {};
        let returnValue;
        if (type === 'grade_prefix') {
            if (data.grades[key]) {
                returnValue = data.grades[key];
            } else {
                returnValue = crypto.randomInt(100, 1000).toString();
                t.set(registryRef, { grades: { [key]: returnValue } }, { merge: true });
            }
        }
        else if (type === 'section_data') {
            if (data.sections[key]) {
                returnValue = data.sections[key];
            } else {
                const secPrefix = crypto.randomInt(100, 1000).toString();
                const sectionName = key.split('_')[1] || "A";
                const letter = sectionName.charAt(0).toUpperCase();
                const nums = crypto.randomInt(10000, 100000);
                const accessCode = `${letter}-${nums}`;
                returnValue = { prefix: secPrefix, access_code: accessCode };
                t.set(registryRef, { sections: { [key]: returnValue } }, { merge: true });
            }
        }
        return returnValue;
    });
}

async function fetchRawCandidatesFromSource() {
    try {
        const data = {};
        const refs = ALL_POSITIONS.map((pos) => db.collection("candidates").doc(pos));
        const snapshots = await db.getAll(...refs);
        snapshots.forEach((snap, index) => {
            data[ALL_POSITIONS[index]] = snap.exists ? (snap.data().options || []) : [];
        });
        return data;
    } catch (err) {
        return null;
    }
}

async function refreshLocalCandidates() {
    try {
        const docRef = db.collection("app_config").doc("candidates_static");
        const doc = await docRef.get();

        if (!doc.exists) {
            GlobalCache.candidates = Object.freeze({});
            GlobalCache.candidateHashMap = Object.freeze({});
            return false;
        }

        const data = doc.data();
        const newCandidates = data.payload || {};

        // ✅ Build hash map (FAST lookup)
        const candidateHashMap = {};

        for (const [position, options] of Object.entries(newCandidates)) {
            candidateHashMap[position] = {};

            for (const c of options) {
                if (c?.id) {
                    const hash = hashCandidateId(c.id);

                    // ⚠️ Safety: detect accidental hash collisions
                    if (candidateHashMap[position][hash]) {
                        console.warn(`Hash collision detected at ${position}`, c.id);
                    }

                    candidateHashMap[position][hash] = c.id;
                }
            }
        }

        // ✅ Replace cache atomically
        GlobalCache.candidates = Object.freeze({ ...newCandidates });
        GlobalCache.candidateHashMap = Object.freeze(candidateHashMap);

        // ✅ Timestamp handling (keep yours)
        const ts = data.lastUpdated;
        GlobalCache.timestamps.candidates = ts && ts.toDate
            ? ts.toDate().toISOString()
            : (ts || new Date().toISOString());

        return true;

    } catch (err) {
        console.error("Candidate refresh failed:", err);
        return false;
    }
}

async function refreshLocalResults() {
    try {
        if (Object.keys(GlobalCache.candidates).length === 0) {
            await refreshLocalCandidates();
        }

        if (!Array.isArray(VotersStaticCache.data) || VotersStaticCache.data.length === 0) {
            await loadVotersStaticCache();
        }

        const stats = {
            total: 0,
            voted: 0,
            percentage: 0,
            grades: {}
        };

        const voters = Array.isArray(VotersStaticCache.data)
            ? VotersStaticCache.data
            : [];

        for (const voter of voters) {
            const grade = String(voter.grade || "Unknown");

            if (!stats.grades[grade]) {
                stats.grades[grade] = {
                    total: 0,
                    voted: 0,
                    missed: 0
                };
            }

            stats.total++;
            stats.grades[grade].total++;

            const live = LiveVoterStatus?.[voter.id] || {};

            if (live.hasVoted === true) {
                stats.voted++;
                stats.grades[grade].voted++;
            }

            if (live.isMissed === true) {
                stats.grades[grade].missed++;
            }
        }

        if (stats.total > 0) {
            stats.percentage = (
                (stats.voted / stats.total) * 100
            ).toFixed(1);
        }

        const leaderboard = {};

        for (const position of Object.keys(GlobalCache.candidates || {})) {
            const list = Array.isArray(GlobalCache.candidates[position])
                ? GlobalCache.candidates[position]
                : [];

            leaderboard[position] = list.map(candidate => ({
                id: String(candidate.id),
                name: candidate.name || "",
                party: candidate.party || "",
                hash: candidate.hash || hashCandidateId(String(candidate.id)),
                votes: 0,
                breakdown: {}
            }));
        }

        if (
            GlobalCache.dashboard &&
            GlobalCache.dashboard.leaderboard &&
            typeof GlobalCache.dashboard.leaderboard === "object"
        ) {
            const oldBoard = GlobalCache.dashboard.leaderboard;

            for (const position of Object.keys(leaderboard)) {
                const oldRaw = oldBoard[position];

                const oldList = Array.isArray(oldRaw)
                    ? oldRaw
                    : [];

                const oldLookup = new Map();

                for (const row of oldList) {
                    oldLookup.set(String(row.id), row);
                }

                for (const item of leaderboard[position]) {
                    const found = oldLookup.get(String(item.id));

                    if (found) {
                        item.votes = Number(found.votes || 0);
                        item.breakdown =
                            found.breakdown &&
                                typeof found.breakdown === "object"
                                ? found.breakdown
                                : {};
                    }
                }
            }
        }

        for (const position of Object.keys(leaderboard)) {
            leaderboard[position].sort(
                (a, b) => (b.votes || 0) - (a.votes || 0)
            );
        }

        GlobalCache.dashboard = {
            isLive: liveSystemStatus?.isLive === true,
            stats,
            leaderboard
        };

        GlobalCache.timestamps.results =
            new Date().toISOString();

        return true;

    } catch (err) {
        console.error("refreshLocalResults failed:", err);
        return false;
    }
}

function generateSubmitToken(jti) {
    if (!jti) throw new Error("jti required for submit token");
    const window = Math.floor(Date.now() / (10 * 60 * 1000));
    return crypto.createHmac("sha256", SECRET).update(`${jti}:${window}`).digest("hex");
}

app.get("/voter/submit-token", requireAuth, requireRole("voter"), (req, res) => {
    res.json({ submitToken: generateSubmitToken(req.user.jti) });
});

function verifySubmitToken(token, jti) {
    if (!token || !jti) return false;
    const now = Math.floor(Date.now() / (10 * 60 * 1000));
    // Check current window and previous (handles clock edge cases)
    for (const w of [now, now - 1]) {
        const expected = crypto.createHmac("sha256", SECRET)
            .update(`${jti}:${w}`)
            .digest("hex");
        try {
            if (Buffer.from(token).length === Buffer.from(expected).length &&
                crypto.timingSafeEqual(Buffer.from(token), Buffer.from(expected))) {
                return true;
            }
        } catch { }
    }
    return false;
}

// --- AUTH MIDDLEWARE ---
function verifyCSRF(req, res, next) {
    const csrfHeader = req.headers["x-csrf-token"];
    if (!csrfHeader || !req.user?.csrfToken) return res.status(403).json({ error: "Missing CSRF token" });

    try {
        const a = Buffer.from(csrfHeader);
        const b = Buffer.from(req.user.csrfToken);
        if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
            return res.status(403).json({ error: "Invalid CSRF token" });
        }
    } catch {
        return res.status(403).json({ error: "Invalid CSRF token" });
    }
    next();
}

async function revokeJti(jti) {
    if (!jti) return;
    await db.collection("revoked_jtis").doc(jti).set({
        revokedAt: admin.firestore.FieldValue.serverTimestamp(),
        expiresAt: admin.firestore.Timestamp.fromMillis(Date.now() + 24 * 60 * 60 * 1000)
    });
}

async function isJtiRevoked(jti) {
    if (!jti) return false;
    const doc = await db.collection("revoked_jtis").doc(jti).get();
    return doc.exists;
}

// Make requireAuth async and use await properly:
async function requireAuth(req, res, next) {
    try {
        let token = null;
        if (req.headers.authorization?.startsWith("Bearer ")) {
            token = req.headers.authorization.split(" ")[1];
        }
        if (!token) {
            token = req.cookies?.__session;
        }
        if (!token || token === "undefined" || token === "null") return res.status(401).end();

        const decoded = jwt.verify(token, SECRET);
        if (!decoded.jti) {
            return res.status(401).json({ error: "Invalid token structure." });
        }
        const revoked = await isJtiRevoked(decoded.jti);
        if (revoked) return res.status(401).json({ error: "Session revoked." });

        req.user = decoded;
        next();
    } catch (err) {
        return res.status(401).end();
    }
}

// Resolves to true only for a valid, non-revoked admin session. Never writes a response.
async function isAdminRequest(req) {
    try {
        let token = null;
        if (req.headers.authorization?.startsWith("Bearer ")) token = req.headers.authorization.split(" ")[1];
        if (!token) token = req.cookies?.__session;
        if (!token || token === "undefined" || token === "null") return false;
        const decoded = jwt.verify(token, SECRET);
        if (!decoded.jti || (await isJtiRevoked(decoded.jti))) return false;
        return decoded.role === "admin" || decoded.role === "superadmin" || decoded.admin === true;
    } catch (_) {
        return false;
    }
}

function requireRole(role) {
    return (req, res, next) => {
        const userRole = String(req.user?.role || "").toLowerCase();
        const portalRoles = ["admin", "superadmin", "election_officer", "adviser", "advisor", "encoder"];
        const hasPermission = userRole === role ||
                             (role === "admin" && (userRole === "superadmin" || req.user?.admin === true)) ||
                             (role === "portal_staff" && portalRoles.includes(userRole));

        if (req.user?.roleExpiresAt && Date.now() > Number(req.user.roleExpiresAt)) {
            return res.status(403).json({ error: "Administrator access has expired." });
        }

        if (!req.user || !hasPermission) {
            logSecurityEvent("UNAUTHORIZED_ACCESS", req, { 
                requiredRole: role, 
                userRole: userRole,
                userEmail: req.user?.email 
            });
            return res.status(403).json({ error: "Forbidden: Insufficient privileges" });
        }
        next();
    };
}

function requireQrRecoveryRole(req, res, next) {
    const userRole = req.user?.role;
    if (!req.user || !isRoleAssignedToQrScanner(userRole, req.user.canScanQr)) {
        logSecurityEvent("UNAUTHORIZED_QR_RECOVERY_ACCESS", req, {
            userRole: userRole || "none",
            userEmail: req.user?.email || null
        });
        return res.status(403).json(QR.errorBody("UNAUTHORIZED_ADVISER", {
            error: "Forbidden: Your role is not assigned to the QR Ballot Recovery Scanner."
        }));
    }
    next();
}

/**
 * @deprecated NOT used on any route. Do NOT add to any endpoint.
 * Use requireAuth (async, checks JTI revocation list) for all authenticated routes.
 * This function is kept only to avoid a reference error if old admin scripts call it,
 * and will throw immediately in production to surface accidental use.
 */
const verifySecureSession = (req, res, next) => {
    if (process.env.NODE_ENV === 'production') {
        console.error('[SECURITY] verifySecureSession called in production — use requireAuth instead');
        return res.status(500).json({ error: "Internal configuration error." });
    }
    let token = req.cookies['__session'];
    if (!token && req.headers.authorization?.startsWith("Bearer ")) {
        token = req.headers.authorization.split(" ")[1];
    }
    if (!token) {
        logSecurityEvent("INVALID_TOKEN", req, { reason: "Missing token" });
        return res.status(401).json({ error: "Access Denied. No secure session. (Missing __session cookie or Bearer token)" });
    }
    jwt.verify(token, SECRET, (err, user) => {
        if (err) {
            logSecurityEvent("INVALID_TOKEN", req, { reason: err.message });
            return res.status(403).json({ error: "Your session is invalid or expired. Please log in again." });
        }
        req.user = user;
        next();
    });
};

async function verifyFirebaseAdmin(req, res, next) {
    const authHeader = req.headers["authorization"];
    if (!authHeader || !authHeader.startsWith("Bearer ")) {
        return res.status(401).json({ error: "Unauthorized: No token provided" });
    }
    const token = authHeader.split(" ")[1];
    try {
        const decodedToken = await admin.auth().verifyIdToken(token);
        const allowedAdminEmail = process.env.ADMIN_EMAIL;
        if (!allowedAdminEmail) throw new Error("ADMIN_EMAIL environment variable is required");
        if (decodedToken.email !== allowedAdminEmail) {
            logSecurityEvent("UNAUTHORIZED_ADMIN", req, { email: decodedToken.email });
            return res.status(403).json({ error: "Unauthorized: Email not recognized as admin" });
        }
        decodedToken.role = "admin";
        req.user = decodedToken;
        next();
    } catch (error) {
        logSecurityEvent("INVALID_ADMIN_TOKEN", req, { error: error.message });
        return res.status(403).json({ error: "Unauthorized: Invalid Token" });
    }
}

function requireAdminKey(req, res, next) {
    const adminKey = req.headers["x-admin-key"];
    const isKeyValid = adminKey && ADMIN_KEY && timingSafeEqualString(String(adminKey), String(ADMIN_KEY));
    const isSuperAdmin = req.user?.role === "superadmin" || req.user?.admin === true;

    if (!isKeyValid && !isSuperAdmin) {
        logSecurityEvent("ADMIN_KEY_FAILED", req, { hasKey: !!adminKey, path: req.originalUrl });
        return res.status(403).json({ error: "Forbidden: Invalid admin key or insufficient role privileges." });
    }
    next();
}

// Dedicated endpoint to verify admin credentials before critical modal actions
app.post("/admin/verify-key", requireAuth, requireRole("admin"), (req, res) => {
    const key = req.body?.key || req.headers["x-admin-key"];
    const isKeyValid = key && ADMIN_KEY && timingSafeEqualString(String(key), String(ADMIN_KEY));
    const isSuperAdmin = req.user?.role === "superadmin";

    if (isKeyValid || isSuperAdmin) {
        return res.json({ success: true, verified: true });
    }
    return res.status(403).json({ success: false, error: "Invalid administrator key." });
});

// --- PURGE FUNCTION ---
async function purgeElectionData() {
    const votesRef = db.collection("votes");
    const resultsRef = db.collection("results");
    const usedNoncesRef = db.collection("used_nonces");
    const recoveryRef = db.collection("receipt_recovery");

    // 1. Delete all votes, nonces, and receipts
    await deleteCollectionInBatches(votesRef);
    await deleteCollectionInBatches(resultsRef);
    await deleteCollectionInBatches(usedNoncesRef);
    await deleteCollectionInBatches(recoveryRef);
    for (const name of ["qr_recoveries", "qr_credentials", "qr_cred_by_voter", "recovery_reviews"]) {
        await deleteCollectionInBatches(db.collection(name));
    }
    try { await qrKeyring.newElection("system:purge"); } catch (e) { console.error("[QR] newElection failed:", e && e.message); }

    // 2. Reset voter states back to unvoted without deleting their records
    const votersSnap = await db.collection("voters").where("hasVoted", "==", true).get();
    if (!votersSnap.empty) {
        let batch = db.batch();
        let count = 0;
        for (const doc of votersSnap.docs) {
            batch.update(doc.ref, {
                hasVoted: false,
                votedAt: admin.firestore.FieldValue.delete(),
                lastBallotId: admin.firestore.FieldValue.delete(),
                receipt: admin.firestore.FieldValue.delete()
            });
            count++;
            if (count % 400 === 0) {
                await batch.commit();
                batch = db.batch();
            }
        }
        if (count % 400 !== 0) await batch.commit();
    }

    // 3. Clear chain heads & RTDB voter statuses
    await deleteCollectionInBatches(db.collection("_meta"));
    await rtdb.ref("voterStatus").remove().catch(() => {});
    await rtdb.ref("activeSessions").remove().catch(() => {});
}

let initPromise = null;

async function ensureSystemReady() {
    if (
        Object.keys(GlobalCache.candidates).length > 0 &&
        VotersStaticCache.data.length > 0
    ) {
        return;
    }

    if (!initPromise) {
        initPromise = (async () => {
            await loadVotersStaticCache();
            await refreshLocalCandidates();
            await loadAggregateDashboard();
            await refreshLocalResults();
        })();
    }

    await initPromise;
}

// --- ROUTES ---

// -- VERIFY CLOUDFLARE
async function verifyCaptcha(token) {
    if (!token || typeof token !== "string") return false;
    try {
        const res = await axios.post(
            "https://challenges.cloudflare.com/turnstile/v0/siteverify",
            new URLSearchParams({
                secret: process.env.TURNSTILE_SECRET,
                response: token
            }),
            { timeout: 8000 }
        );
        EBTelemetry.providers.turnstile.ok++;
        EBTelemetry.providers.turnstile.updatedAt = Date.now();
        return res.data?.success === true;
    } catch (e) {
        EBTelemetry.providers.turnstile.fail++;
        EBTelemetry.providers.turnstile.lastError = e.message;
        EBTelemetry.providers.turnstile.updatedAt = Date.now();
        console.error("[CAPTCHA] verification request failed:", e.message);
        return false; // fail closed
    }
}

// -- ALERTS

app.get("/admin/alerts", requireAuth, requireRole("admin"), async (req, res) => {
    try {
        const alerts = await alertManager.getActiveAlerts();
        res.json(alerts);
    } catch (e) {
        console.error("[ALERT API] Failed to fetch alerts:", e);
        res.status(500).json({ error: "Failed to fetch alerts" });
    }
});

app.post("/admin/correct-name", requireAuth, requireRole("admin"), verifyCSRF, async (req, res) => {
    try {
        const { lvn, id, newName, reason, adminOverride, overrideReason } = req.body;
        const electionConfig = await getUnifiedElectionConfig(false);
        const regAuth = ElectionMgmt.authorizeRegistrationAction({
            config: electionConfig,
            adminOverride: adminOverride === true,
            overrideReason: overrideReason || reason || "",
            nowMs: Date.now()
        });
        if (!regAuth.allowed) {
            return res.status(regAuth.status).json({ error: regAuth.error, code: regAuth.code });
        }
        if (regAuth.overridden) {
            await logAdminAction(req, "REGISTRATION_OVERRIDE_CORRECTION", {
                reason: sanitizeInput(overrideReason || reason || "Admin override"),
                electionId: electionConfig.electionId
            });
        }
        if ((!lvn && !id) || !newName) return res.status(400).json({ error: "Voter LVN/ID and newName are required." });
        const cleanName = sanitizeInput(newName).trim().toUpperCase().replace(/\s+/g, " ");
        const normalizedId = String(id || "").trim();
        const validId = /^[a-f0-9]{64}$/.test(normalizedId);
        if (!validId && !lvn) return res.status(400).json({ error: "A valid voter ID or LVN is required." });
        const docId = validId ? normalizedId : hashLVN(String(lvn).trim());
        const voterRef = db.collection("voters").doc(docId);
        const snap = await voterRef.get();
        if (!snap.exists) return res.status(404).json({ error: "Voter not found." });
        const oldData = snap.data() || {};
        const oldName = oldData.name || "";
        if (oldName === cleanName) return res.status(409).json({ error: "Name is already the same." });
        await voterRef.update({
            name: cleanName, nameKey: cleanName,
            nameCorrectedAt: admin.firestore.FieldValue.serverTimestamp()
        });
        const cachedVoter = VotersStaticCache.data.find(v => v.id === docId);
        if (cachedVoter) cachedVoter.name = cleanName;
        await db.collection("nameCorrections").add({
            voterId: docId, lvnLast4: oldData.lvnLast4 || "????", oldName, newName: cleanName,
            reason: sanitizeInput(reason || "Manual correction"),
            correctedBy: req.user?.email || "admin",
            createdAt: admin.firestore.FieldValue.serverTimestamp()
        });
        return res.json({ success: true, voterId: docId, oldName, newName: cleanName });
    } catch (err) {
        console.error(err);
        return res.status(500).json({ error: "Internal server error." });
    }
});

app.post("/admin/test-alert", requireAuth, requireRole("admin"), verifyCSRF, async (req, res) => {
    await alertManager.createAlert(
        'api_error',
        'major',
        'Test Alert',
        'If you see this, alerts are working.',
        {},
        null
    );

    res.json({ ok: true });
});

app.post("/admin/alerts/:id/dismiss", requireAuth, requireRole("admin"), async (req, res) => {
    try {
        const alertId = req.params.id;
        const adminId = req.user?.uid || req.user?.email || 'unknown';
        const result = await alertManager.dismissAlert(alertId, adminId, req.user?.role);
        if (result.success) {
            res.json({ success: true, message: "Alert dismissed and logged" });
        } else {
            res.status(400).json({ error: result.error });
        }
    } catch (e) {
        console.error("[ALERT API] Failed to dismiss alert:", e);
        res.status(500).json({ error: "Failed to dismiss alert" });
    }
});

app.post("/admin/alerts/:id/acknowledge", requireAuth, requireRole("admin"), async (req, res) => {
    try {
        const alertId = req.params.id;
        const result = await alertManager.acknowledgeAlert(alertId);
        if (result.success) {
            res.json({ success: true, message: "Alert acknowledged" });
        } else {
            res.status(400).json({ error: result.error });
        }
    } catch (e) {
        console.error("[ALERT API] Failed to acknowledge alert:", e);
        res.status(500).json({ error: "Failed to acknowledge alert" });
    }
});

app.get("/admin/alerts/logs", requireAuth, requireRole("admin"), async (req, res) => {
    try {
        const limit = parseInt(req.query.limit) || 50;
        const logs = await alertManager.getAlertLogs(limit);
        res.json(logs);
    } catch (e) {
        console.error("[ALERT API] Failed to fetch alert logs:", e);
        res.status(500).json({ error: "Failed to fetch alert logs" });
    }
});

app.get("/admin/alerts/status", requireAuth, requireRole("admin"), async (req, res) => {
    try {
        const activeAlerts = await alertManager.getActiveAlerts();
        const hasCritical = activeAlerts.some(a => a.level === 'critical');
        const hasMajor = activeAlerts.some(a => a.level === 'major');
        const hasUnacknowledged = activeAlerts.some(a => !a.acknowledged);

        res.json({
            totalActive: activeAlerts.length,
            hasCritical,
            hasMajor,
            hasUnacknowledged,
            alertsByLevel: {
                critical: activeAlerts.filter(a => a.level === 'critical').length,
                major: activeAlerts.filter(a => a.level === 'major').length,
                minor: activeAlerts.filter(a => a.level === 'minor').length,
                normal: activeAlerts.filter(a => a.level === 'normal').length
            }
        });
    } catch (e) {
        console.error("[ALERT API] Failed to fetch alert status:", e);
        res.status(500).json({ error: "Failed to fetch alert status" });
    }
});

app.post("/admin/system/status", requireAuth, requireRole("admin"), async (req, res) => {
    try {
        const { isLive, isPaused, isQueue, expectedConfigVersion, reason } = req.body;
        if (typeof isLive !== "boolean" && typeof isPaused !== "boolean" && typeof isQueue !== "boolean") {
            return res.status(400).json({ error: "Invalid status values" });
        }
        const activeSessionCount = await getActiveSessionCountAndPrune();
        const result = await updateUnifiedElectionConfig({
            expectedVersion: expectedConfigVersion,
            req,
            auditAction: "UPDATE_SYSTEM_STATUS",
            reason,
            mutator: (current) => {
                const check = ElectionMgmt.validateOperationalUpdate(current, { isLive, isPaused, isQueue }, { activeSessionCount, nowMs: Date.now() });
                if (!check.ok) {
                    const err = new Error(Object.values(check.errors)[0]);
                    err.code = "VALIDATION_ERROR";
                    err.errors = check.errors;
                    throw err;
                }
                return { operational: check.nextOperational };
            }
        });
        res.json({
            success: true,
            message: "System status updated",
            configVersion: result.config.configVersion,
            operational: result.config.operational,
            lifecycle: result.lifecycle
        });
    } catch (e) {
        if (e.code === "STALE_CONFIG") return res.status(409).json({ error: e.message, code: e.code, currentVersion: e.currentVersion });
        if (e.code === "VALIDATION_ERROR") return res.status(400).json({ error: e.message, errors: e.errors });
        console.error("Update status error:", e);
        res.status(500).json({ error: "Failed to update system status" });
    }
});

async function detectVotingAnomalies(req, voterId) {
    try {
        const recentVotes = await db.collection("votes")
            .where("ip", "==", req.ip)
            .where("createdAt", ">", admin.firestore.Timestamp.fromMillis(Date.now() - 60000))
            .get();

        // 🚨 Too many votes from same IP
        if (recentVotes.size > 10) {
            await createAlert(
                "tamper",
                "major",
                "⚠️ Suspicious Voting Pattern",
                "Multiple votes from same IP in short time. If the voting session was done in school, kindly dismiss this alert.",
                { ip: req.ip, count: recentVotes.size }
            );
        }

        const deviceId = req.headers["user-agent"] || "unknown";
        const deviceVotes = await db.collection("votes")
            .where("device", "==", deviceId)
            .limit(6)
            .get();

        const uniqueVoters = new Set();
        deviceVotes.forEach(doc => uniqueVoters.add(doc.data().voterId));

        if (uniqueVoters.size > 5) {
            await createAlert(
                "tamper",
                "major",
                "⚠️ Device Abuse Detected",
                "Too many voters using same device",
                { deviceId, voters: uniqueVoters.size }
            );
        }

    } catch (e) {
        console.error("Anomaly detection error:", e);
    }
}

// Client-side error reporting endpoint
app.post("/client-error-report", requireAuth, requireRole("admin"), async (req, res) => {
    try {
        const { type, message, stack, url, line, column, userAgent } = req.body;
        let level = "minor";
        let alertType = "script_error";

        if (type === "API_ERROR" || message?.includes("fetch") || message?.includes("network")) {
            level = "major";
            alertType = "client_api_error";
        } else if (type === "RENDER_ERROR" || message?.includes("render") || message?.includes("React")) {
            level = "major";
            alertType = "render_error";
        }

        await alertManager.createAlert(
            alertType,
            level,
            `Client ${type || "Error"}`,
            message || "Unknown client-side error",
            { stack: stack?.substring(0, 1000), url, line, column, userAgent: userAgent?.substring(0, 500), ip: req.ip },
            60 * 60 * 1000
        );
        return res.status(200).json({ success: true });
    } catch (e) {
        return res.status(500).json({ error: "Failed to process error report" });
    }
});

// --- ADMIN AUTH ROUTES ---
app.post("/admin/login", adminLoginLimiter, async (req, res) => {
    const { idToken, captchaToken } = req.body;
    if (!req.headers["user-agent"]) return res.status(403).end();
    if (!captchaToken) return res.status(400).json({ error: "Complete security verification first" });
    if (!(await verifyCaptcha(captchaToken))) return res.status(403).json({ error: "Security verification failed" });
    if (!idToken) return res.status(400).json({ error: "Authentication token required." });

    let decodedToken;
    try {
        decodedToken = await admin.auth().verifyIdToken(idToken, true);
    } catch (err) {
        await logSecurityEvent("ADMIN_LOGIN_FAILED", req, { reason: "invalid_id_token", error: err.message });
        await new Promise(r => setTimeout(r, 400));
        return res.status(401).json({ error: "Invalid credentials." });
    }

    const userEmail = (decodedToken.email || "").trim().toLowerCase();
    
    // 1. Resolve role from Firebase Auth Custom Claims, fallback to ADMIN_EMAIL allowlist if set
    let assignedRole = decodedToken.role || (decodedToken.admin === true ? "admin" : null);

    // Optional Firestore fallback if roles are stored in a `users` or `admins` collection:
    if (!assignedRole) {
        const adminDoc = await db.collection("admins").doc(decodedToken.uid).get();
        if (adminDoc.exists) {
            assignedRole = adminDoc.data().role || "admin";
        }
    }

    // Fallback to environment variable allowlist if configured
    if (!assignedRole && process.env.ADMIN_EMAIL) {
        const allowedAdmins = process.env.ADMIN_EMAIL.split(",").map(e => e.trim().toLowerCase()).filter(Boolean);
        if (allowedAdmins.includes(userEmail)) {
            assignedRole = "admin";
        }
    }

    // Allow designated administrative roles through the admin portal
    const allowedPortalRoles = ["admin", "superadmin", "election_officer", "adviser", "advisor", "encoder"];
    if (!assignedRole || !allowedPortalRoles.includes(String(assignedRole).toLowerCase())) {
        await logSecurityEvent("UNAUTHORIZED_ADMIN_LOGIN", req, { uid: decodedToken.uid, email: userEmail, role: assignedRole || "none" });
        await new Promise(r => setTimeout(r, 400));
        return res.status(403).json({ error: "Forbidden: Account does not have an administrative role assigned in Firebase." });
    }

    try {
        const userRecord = await admin.auth().getUser(decodedToken.uid);
        if (userRecord.disabled) return res.status(403).json({ error: "Account disabled." });
    } catch (userError) {
        await logSecurityEvent("ADMIN_LOGIN_FAILED", req, {
            uid: decodedToken.uid, reason: "user_not_found_in_auth", error: userError.message
        });
        await new Promise(r => setTimeout(r, 400));
        return res.status(401).json({ error: "Invalid credentials." });
    }

    const adminJti = crypto.randomBytes(16).toString("hex");
    const adminCsrfToken = crypto.randomBytes(32).toString("hex");
    const canScanQr = isRoleAssignedToQrScanner(assignedRole, decodedToken.qrScanAssigned);
    const token = jwt.sign({
        uid: decodedToken.uid,
        email: decodedToken.email,
        role: assignedRole,
        canScanQr,
        jti: adminJti,
        csrfToken: adminCsrfToken,
        iat: Math.floor(Date.now() / 1000)
    }, SECRET, { expiresIn: "2h" });

    res.cookie("__session", token, {
        httpOnly: true,
        secure: true,
        sameSite: "none",
        path: "/",
        maxAge: 2 * 60 * 60 * 1000
    });
    await logSecurityEvent("ADMIN_LOGIN_SUCCESS", req, { email: decodedToken.email, uid: decodedToken.uid });
    // The session lives in the HttpOnly cookie. Returning the JWT to JavaScript makes it stealable
    // by XSS, so it is opt-in only (ADMIN_TOKEN_IN_BODY=true) for browsers that block 3rd-party cookies.
    return res.json({
        success: true,
        role: assignedRole,
        canScanQr,
        csrfToken: adminCsrfToken,
        ...(process.env.ADMIN_TOKEN_IN_BODY === "true" ? { token } : {})
    });
});

app.post("/logout", async (req, res) => {
    try {
        const token = req.cookies?.__session ||
            (req.headers.authorization?.startsWith("Bearer ") ? req.headers.authorization.split(" ")[1] : null);
        if (token) {
            try {
                const decoded = jwt.verify(token, SECRET);
                if (decoded?.jti) await revokeJti(decoded.jti);
                if (decoded?.uid) await rtdb.ref(`activeSessions/${decoded.uid}`).remove().catch(() => {});
            } catch (_) {}
        }

        res.clearCookie("__session", {
            httpOnly: true,
            secure: true,
            sameSite: "none",
            path: "/"
        });

        return res.json({ success: true });
    } catch (err) {
        console.error("Voter logout error:", err);
        return res.status(500).json({ error: "Logout failed" });
    }
});

// Plain session check (page load / session restore). A wrong "password" can no longer surface
// here as a 403, which the dashboard used to read as "session expired".
app.get("/admin/verify", requireAuth, requireRole("portal_staff"), async (req, res) => {
    const canScanQr = isRoleAssignedToQrScanner(req.user.role, req.user.canScanQr);
    res.json({
        success: true,
        role: req.user.role,
        canScanQr,
        csrfToken: req.user.csrfToken,
        user: {
            email: req.user.email,
            uid: req.user.uid,
            role: req.user.role,
            canScanQr
        }
    });
});

// ---------------------------------------------------------------------------
// SUPER-ADMIN PASSWORD CONFIRMATION (step-up auth via Firebase)
// The dashboard re-authenticates the CURRENTLY LOGGED-IN account with its own Firebase password
// and sends the fresh ID token here. It is accepted only if it belongs to the same account as the
// session, came from a password sign-in within the last 3 minutes, and the session is a
// superadmin. On success we return a 2-minute proof bound to this session. Wrong passwords fail
// inside Firebase and never reach this route.
// ---------------------------------------------------------------------------
const ADMIN_REAUTH_KEY = deriveSubkey(SECRET, "admin-reauth");

const adminReauthLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    max: 10,
    skipSuccessfulRequests: true,
    message: { success: false, error: "Too many failed confirmations. Try again later." },
    standardHeaders: true,
    legacyHeaders: false,
    keyGenerator: (req) => getClientIp(req),
});

function isSuperAdminSession(req) {
    return String(req.user?.role || "").toLowerCase() === "superadmin";
}

// Error messages below intentionally avoid the words "CSRF" and "insufficient privileges" so the
// dashboard shows them in place instead of logging the admin out.
app.post("/admin/reauth", requireAuth, requireRole("admin"), verifyCSRF, adminReauthLimiter, async (req, res) => {
    if (!isSuperAdminSession(req)) {
        return res.status(403).json({ success: false, error: "Only Super Admins can perform this action." });
    }

    const { idToken } = req.body || {};
    if (!idToken || typeof idToken !== "string") {
        return res.status(400).json({ success: false, error: "Password confirmation failed." });
    }

    let decoded;
    try {
        decoded = await admin.auth().verifyIdToken(idToken, true);
    } catch (err) {
        await logSecurityEvent("ADMIN_REAUTH_FAILED", req, { reason: "invalid_id_token", error: err.message });
        return res.status(400).json({ success: false, error: "Password confirmation failed. Please try again." });
    }

    const nowSec = Math.floor(Date.now() / 1000);
    const isSamePerson = decoded.uid === req.user.uid;
    const usedPassword = decoded.firebase && decoded.firebase.sign_in_provider === "password";
    const isFresh = typeof decoded.auth_time === "number" && (nowSec - decoded.auth_time) <= 180;

    if (!isSamePerson || !usedPassword || !isFresh) {
        await logSecurityEvent("ADMIN_REAUTH_FAILED", req, {
            uid: req.user.uid, isSamePerson, usedPassword, isFresh
        });
        return res.status(403).json({ success: false, error: "Password confirmation was not accepted for this account." });
    }

    const reauthToken = jwt.sign(
        { purpose: "admin_reauth", uid: req.user.uid, sid: req.user.jti },
        ADMIN_REAUTH_KEY,
        { expiresIn: 120 }
    );
    await logSecurityEvent("ADMIN_REAUTH_SUCCESS", req, { uid: req.user.uid, email: req.user.email });
    return res.json({ success: true, reauthToken, expiresIn: 120 });
});

// Server-side enforcement: only a superadmin holding a fresh reauth proof for THIS session passes.
function requireSuperReauth(req, res, next) {
    if (!isSuperAdminSession(req)) {
        return res.status(403).json({ error: "Only Super Admins can perform this action." });
    }
    const proof = req.headers["x-reauth-token"];
    if (!proof) {
        return res.status(403).json({ error: "Password confirmation required." });
    }
    try {
        const d = jwt.verify(String(proof), ADMIN_REAUTH_KEY);
        if (d.purpose !== "admin_reauth" || d.uid !== req.user.uid || d.sid !== req.user.jti) {
            throw new Error("proof mismatch");
        }
        return next();
    } catch (e) {
        return res.status(403).json({ error: "Password confirmation expired. Please confirm your password again." });
    }
}

// Applied to /admin/settings/session: only requests that change Mock Election Mode need the proof.
function gateMockElectionToggle(req, res, next) {
    if (req.body && typeof req.body.isMockElection === "boolean") return requireSuperReauth(req, res, next);
    return next();
}

// --- PUBLIC ROUTES ---
app.get("/settings", async (req, res) => {
    try {
        const [unified, strictProtocolsDoc] = await Promise.all([
            getUnifiedElectionConfig(true),
            db.collection("settings").doc("strictProtocols").get()
        ]);
        const nowMs = Date.now();
        const lifecycle = ElectionMgmt.deriveElectionLifecycle(unified, nowMs);
        const strictProtocols = strictProtocolsDoc.exists ? strictProtocolsDoc.data() : { maxDevices: STRICT_PROTOCOLS_DEFAULT_MAX_DEVICES };

        res.set("Cache-Control", "no-store");
        res.json({
            configVersion: unified.configVersion,
            electionId: unified.electionId,
            timezone: unified.timezone,
            serverTimeMs: nowMs,
            isLive: unified.operational.isLive,
            isPaused: unified.operational.isPaused,
            isQueue: unified.operational.isQueue,
            isMockElection: unified.operational.isMockElection,
            activeGrade: unified.operational.activeGrade,
            gradeSessions: unified.operational.gradeSessions,
            votingTimeLimitMinutes: unified.operational.votingTimeLimitMinutes,
            voterTimeoutMinutes: unified.operational.votingTimeLimitMinutes,
            schedule: unified.schedule,
            lifecycle,
            strictProtocols
        });
    } catch (e) {
        res.status(500).json({ error: "Settings Error" });
    }
});

app.get("/assisted-device/status", async (req, res) => {
    try {
        const deviceFingerprints = getAssistedDeviceFingerprintCandidates(req);

        for (const deviceFingerprint of deviceFingerprints) {
            const deviceSnap = await db.collection("activated_devices").doc(deviceFingerprint).get();
            if (!deviceSnap.exists) continue;
            const data = deviceSnap.data() || {};
            const expiresAt = data.expiresAt?.toDate ? data.expiresAt.toDate() : new Date(data.expiresAt || 0);

            if (isActiveAssistedDeviceData(data, expiresAt, req)) {
                return res.json(buildAssistedDeviceStatusPayload(data, expiresAt));
            }
        }

        const sharedSession = await materializeSharedPcVotingSessionForRequest(req);
        if (sharedSession) {
            return res.json(buildAssistedDeviceStatusPayload(sharedSession.data, sharedSession.expiresAt));
        }

        return res.json({ active: false });
    } catch (e) {
        console.error("[ASSISTED DEVICE STATUS]", e);
        return res.status(500).json({ error: "Failed to load assisted device status." });
    }
});

function normalizeName(name) {
    return String(name)
        .trim()
        .toUpperCase()
        .replace(/\s+/g, " ");
}

app.get("/candidates", async (req, res) => {
    try {
        let candidateMap = GlobalCache.candidates;

        if (!candidateMap || Object.keys(candidateMap).length === 0) {
            await refreshLocalCandidates();
            candidateMap = GlobalCache.candidates || {};
        }

        const showAll = req.query?.all === "1";
        let activeOrg = String(req.query?.organization || "").trim();
        if (!showAll && !activeOrg) {
            try {
                const inst = await getInstitutionProfile(false);
                activeOrg = String(inst?.profile?.orgName || "").trim();
            } catch (e) { /* ignore */ }
        }
        const activeOrgLower = activeOrg.toLowerCase();

        const safeCandidates = Object.entries(candidateMap).map(([position, options]) => {
            const filtered = (options || []).filter(c => {
                if (showAll || !activeOrgLower) return true;
                const cOrg = String(c.organization || "").trim().toLowerCase();
                return cOrg === activeOrgLower;
            });
            return {
                position,
                options: filtered.map(c => ({
                    name: c.name || "",
                    party: c.party || "",
                    organization: c.organization || "",
                    image: c.img || "",
                    hash: c.hash || hashCandidateId(c.id)
                }))
            };
        }).filter(p => p.options.length > 0);

        res.set("Cache-Control", "no-store");
        return res.json(safeCandidates);

    } catch (err) {
        console.error("Candidates route error:", err);
        return res.status(500).json({ error: "Failed to load candidates" });
    }
});

app.get("/mock/candidates", (req, res) => {
    if (liveSystemStatus.isMockElection !== true) {
        return res.status(403).json({ error: "Mock mode is not currently active." });
    }
    res.set("Cache-Control", "no-store");
    return res.json(MOCK_CANDIDATES);
});

app.get("/dashboard", async (req, res) => {
    try {
        const dashboard = GlobalCache.dashboard;

        if (!dashboard || Object.keys(dashboard).length === 0) {
            return res.status(503).json({
                error: "Dashboard data not ready",
                lastUpdated: GlobalCache.timestamps.results || null
            });
        }

        res.set("Cache-Control", "no-store");

        let isOpenNow = liveSystemStatus.isLive === true && liveSystemStatus.isPaused !== true;
        try {
            const unified = await getUnifiedElectionConfig(false);
            const lifecycle = ElectionMgmt.deriveElectionLifecycle(unified, Date.now());
            isOpenNow = lifecycle.canVoteNow === true;
        } catch (_) {}

        // While voting is open the public sees turnout only. Live candidate tallies allow voter influence
        // and make small groups identifiable. Admins always see everything; set PUBLIC_LIVE_RESULTS=true
        // to restore the old public behaviour.
        if (isOpenNow && process.env.PUBLIC_LIVE_RESULTS !== "true" &&
            !(await isAdminRequest(req))) {
            return res.json({
                isLive: true,
                resultsHidden: true,
                stats: dashboard.stats || {},
                leaderboard: {},
                lastUpdated: GlobalCache.timestamps.results || null
            });
        }

        return res.json({
            ...dashboard,
            isLive: isOpenNow,
            lastUpdated: GlobalCache.timestamps.results || null
        });

    } catch (err) {
        console.error("Dashboard route error:", err);
        return res.status(500).json({ error: "Failed to load dashboard" });
    }
});

// --- VERIFIABLE VOTING: PUBLIC BULLETIN BOARD ---
app.get("/public-receipts", publicReadLimiter, async (req, res) => {
    try {
        // Pagination controls (safe limits)
        const limit = Math.min(Math.max(parseInt(req.query.limit, 10) || 50, 1), 100);
        const cursor = req.query.cursor || null;

        let query = db.collection("votes")
            .orderBy("createdAt", "asc")
            .limit(limit);

        if (cursor) {
            query = query.startAfter(new Date(cursor));
        }

        const votesSnap = await query.get();

        const receipts = [];
        let lastTimestamp = null;

        for (const doc of votesSnap.docs) {
            const data = doc.data();
            const ts = data.createdAt ? data.createdAt.toDate().toISOString() : null;
            if (ts) lastTimestamp = ts;

            // CRITICAL: Never expose raw receipt, only masked version
            const masked = maskReceipt(data.receipt);

            receipts.push({
                receiptMask: masked.mask,
                receiptHash: masked.hash,
                timestamp: ts,
                blockHash: data.hash,
                prevBlockHash: data.prevHash,
                sequence: data.sequence
            });
        }

        // Only verify chain on FIRST page (avoid repeated heavy checks)
        let chainInfo = null;
        if (!cursor) {
            chainInfo = await verifyHashChain(votesSnap);
        }

        res.set("Cache-Control", "no-store, no-cache, must-revalidate, proxy-revalidate");
        res.set("Pragma", "no-cache");
        res.set("Expires", "0");

        return res.json({
            receipts,
            pageSize: receipts.length,
            nextCursor: lastTimestamp,
            chainValid: chainInfo ? chainInfo.valid : undefined,
            pageVerified: chainInfo ? chainInfo.totalVotes : undefined, // was "totalVerified": it only ever covered this page
            verificationScope: chainInfo ? "first_page_only" : undefined,
            pageIntegrity: crypto.createHash('sha256')
                .update(JSON.stringify(receipts.map(r => r.blockHash)))
                .digest('hex')
        });

    } catch (e) {
        console.error("Public receipts error:", e);
        return res.status(500).json({
            error: "Failed to retrieve public receipts"
        });
    }
});

app.post("/verify-receipt", rateLimit({
    windowMs: 60 * 1000,
    max: 30,
    message: { error: "Too many verification attempts" }
}), async (req, res) => {
    try {
        // Accept receipt in POST body instead of URL parameter
        const { receipt } = req.body;

        if (!receipt || typeof receipt !== 'string' || receipt.length !== 64) {
            return res.status(400).json({ error: "Invalid receipt format" });
        }

        // Sanitize input
        const sanitizedReceipt = receipt.replace(/[^a-f0-9]/g, '');
        if (sanitizedReceipt.length !== 64) {
            return res.status(400).json({ error: "Invalid receipt characters" });
        }

        const votesSnap = await db.collection("votes")
            .where("receipt", "==", sanitizedReceipt)
            .limit(1)
            .get();

        if (votesSnap.empty) {
            return res.json({
                found: false,
                message: "Receipt not found in public ledger"
            });
        }

        const voteData = votesSnap.docs[0].data();
        const masked = maskReceipt(voteData.receipt);

        // Return verification without exposing raw receipt
        res.json({
            found: true,
            verified: true,
            message: "Vote is recorded and included in the blockchain",
            receiptMask: masked.mask,  // User can confirm first/last chars match their copy
            timestamp: voteData.createdAt ? voteData.createdAt.toDate().toISOString() : null,
            blockHash: voteData.hash,
            prevBlockHash: voteData.prevHash,
            sequence: voteData.sequence,
            // Verification proof (hash of receipt + block hash)
            inclusionProof: crypto.createHash('sha256')
                .update(sanitizedReceipt + voteData.hash)
                .digest('hex')
        });
    } catch (e) {
        console.error("Verify receipt error:", e);
        res.status(500).json({ error: "Verification failed" });
    }
});

// --- VERIFIABLE VOTING: HASH CHAIN VERIFICATION ---
const VerifiedShardCheckpoints = new Map();

async function verifyHashChain(shardFilter = null, forceFullScan = false) {
    try {
        let votesSnap;
        if (shardFilter && typeof shardFilter === "object" && Array.isArray(shardFilter.docs)) {
            votesSnap = shardFilter;
            shardFilter = null;
            forceFullScan = true;
        } else if (!forceFullScan && !shardFilter && VerifiedShardCheckpoints.size > 0) {
            const shardsMetaSnap = await db.collection("_meta").get();
            let invalidCount = 0;
            let totalVerified = 0;
            for (const metaDoc of shardsMetaSnap.docs) {
                if (!metaDoc.id.startsWith("chain_shard_")) continue;
                const shardId = metaDoc.id;
                const checkpoint = VerifiedShardCheckpoints.get(shardId) || { sequence: 0, hash: `GENESIS_${shardId}` };
                const currentCount = Number(metaDoc.data().count || 0);
                if (currentCount < checkpoint.sequence) {
                    invalidCount++;
                    continue;
                }
                if (currentCount === checkpoint.sequence) {
                    if (checkpoint.sequence > 0 && metaDoc.data().hash !== checkpoint.hash) {
                        invalidCount++;
                    }
                    totalVerified += currentCount;
                    continue;
                }
                const deltaSnap = await db.collection("votes")
                    .where("shardId", "==", shardId)
                    .where("sequence", ">", checkpoint.sequence)
                    .orderBy("sequence", "asc").get();
                let expectedPrev = checkpoint.hash;
                let lastSeq = checkpoint.sequence;
                let shardInvalid = 0;
                for (const doc of deltaSnap.docs) {
                    const vote = doc.data();
                    if (Number(vote.sequence) !== lastSeq + 1) shardInvalid++;
                    if (vote.prevHash !== expectedPrev) shardInvalid++;
                    const payloadToHash = vote.type === "REVOCATION"
                        ? `REVOKE:${vote.targetReceipt}:${vote.prevHash}`
                        : vote.receipt + vote.prevHash + stableStringify(vote.selections || {});
                    const expectedHash = crypto.createHash("sha256").update(payloadToHash).digest("hex");
                    if (vote.hash !== expectedHash) shardInvalid++;
                    expectedPrev = vote.hash;
                    lastSeq = Number(vote.sequence || lastSeq + 1);
                }
                if (lastSeq !== currentCount) shardInvalid++;
                invalidCount += shardInvalid;
                if (shardInvalid === 0) VerifiedShardCheckpoints.set(shardId, { sequence: lastSeq, hash: expectedPrev });
                totalVerified += lastSeq;
            }
            return {
                valid: invalidCount === 0, totalVotes: totalVerified, invalidCount,
                firstInvalidIndex: invalidCount > 0 ? 1 : -1,
                message: invalidCount === 0
                    ? `Incremental hash chain integrity verified (${totalVerified} votes)`
                    : `Hash chain broken at ${invalidCount} position(s)`
            };
        } else {
            let query = db.collection("votes").orderBy("sequence", "asc");
            if (shardFilter) query = db.collection("votes").where("shardId", "==", shardFilter).orderBy("sequence", "asc");
            votesSnap = await query.get();
        }
        if (votesSnap.empty) return { valid: true, message: "No votes to verify", totalVotes: 0, invalidCount: 0, firstInvalidIndex: -1 };

        const shardPrevHashes = {};
        const shardLastSeq = {};
        let index = 0, invalidCount = 0, firstInvalidIndex = -1;
        const orderedDocs = [...votesSnap.docs].sort((a, b) => Number(a.data().sequence || 0) - Number(b.data().sequence || 0));
        for (const doc of orderedDocs) {
            const vote = doc.data();
            const shardKey = vote.shardId || "LEGACY_SINGLE_CHAIN";
            const expectedPrev = shardPrevHashes[shardKey] || (vote.shardId ? `GENESIS_${vote.shardId}` : "GENESIS");
            if (vote.prevHash !== expectedPrev) {
                invalidCount++;
                if (firstInvalidIndex === -1) firstInvalidIndex = index;
            } else {
                const payloadToHash = vote.type === "REVOCATION"
                    ? `REVOKE:${vote.targetReceipt}:${vote.prevHash}`
                    : vote.receipt + vote.prevHash + stableStringify(vote.selections || {});
                const expectedHash = crypto.createHash("sha256").update(payloadToHash).digest("hex");
                if (vote.hash !== expectedHash) {
                    invalidCount++;
                    if (firstInvalidIndex === -1) firstInvalidIndex = index;
                }
            }
            shardPrevHashes[shardKey] = vote.hash;
            shardLastSeq[shardKey] = Number(vote.sequence || 0);
            index++;
        }
        if (invalidCount === 0 && !shardFilter) {
            for (const [shardId, hash] of Object.entries(shardPrevHashes)) {
                if (shardId.startsWith("chain_shard_")) VerifiedShardCheckpoints.set(shardId, { sequence: shardLastSeq[shardId], hash });
            }
        }
        return {
            valid: invalidCount === 0, totalVotes: index, invalidCount, firstInvalidIndex,
            message: invalidCount === 0
                ? `Hash chain integrity verified across ${Object.keys(shardPrevHashes).length} shard(s)`
                : `Hash chain broken at ${invalidCount} position(s)`
        };
    } catch (e) {
        return { valid: false, message: "Verification error: " + e.message, totalVotes: 0, invalidCount: 0, firstInvalidIndex: -1 };
    }
}

async function monitorIntegrity() {
  try {
    const result = await verifyHashChain();
    lastIntegrityResult = { valid: result.valid === true, at: Date.now(), message: result.message };

    if (!result.valid) {
        await createAlert(
            "tamper",
            "critical",
            "🚨 Tamper Detected",
            "Vote hash chain is broken.",
            result
        );
    }
  } catch (e) {
    console.error("[INTEGRITY MONITOR]", e.message);
  }
}
setInterval(monitorIntegrity, 30 * 60 * 1000);

app.get("/admin/verify-chain", requireAuth, requireRole("admin"), async (req, res) => {
    try {
        const chainInfo = await verifyHashChain(null, true);
        res.json(chainInfo);
    } catch (e) {
        res.status(500).json({ error: "Chain verification failed" });
    }
});

app.post("/admin/integrity-check", requireAuth, requireRole("admin"), verifyCSRF, async (req, res) => {
    try {
        const [chainInfo, totalVotesSnap, revocationSnap, votedVotersSnap] = await Promise.all([
            verifyHashChain(null, true),
            db.collection("votes").count().get(),
            db.collection("votes").where("type", "==", "REVOCATION").count().get(),
            db.collection("voters").where("hasVoted", "==", true).count().get()
        ]);

        const totalVoteDocs = totalVotesSnap.data().count;
        const revocations = revocationSnap.data().count;
        const activeBallots = Math.max(0, totalVoteDocs - (2 * revocations));
        const votedVoters = votedVotersSnap.data().count;
        const aggregateVoted = Number(GlobalCache.dashboard?.stats?.voted ?? 0);
        const countsMatch = (activeBallots === votedVoters) && (activeBallots === aggregateVoted);

        lastIntegrityResult = { valid: chainInfo.valid === true, at: Date.now(), message: chainInfo.message };
        lastAggregateCheck = { valid: countsMatch, at: Date.now() };

        if (!chainInfo.valid || !countsMatch) {
            await alertManager.createAlert(
                "vote_integrity",
                "critical",
                "Vote Integrity Check Failed",
                !chainInfo.valid
                    ? `Hash chain verification failed (${chainInfo.invalidCount} invalid record(s)).`
                    : `Tally mismatch: ${activeBallots} active ballot(s), ${votedVoters} voted voter(s), ${aggregateVoted} in aggregate.`,
                { chainInfo, activeBallots, votedVoters, aggregateVoted },
                null
            );
        } else {
            await alertManager.clearResolvedAlerts("vote_integrity");
        }

        await logAdminAction(req, "RUN_VOTE_INTEGRITY_CHECK", {
            chainValid: chainInfo.valid,
            activeBallots,
            votedVoters,
            aggregateVoted,
            countsMatch
        });

        return res.json({
            success: true,
            checkedAt: new Date().toISOString(),
            chain: chainInfo,
            reconciliation: {
                activeBallots,
                votedVoters,
                aggregateVoted,
                revocations,
                countsMatch
            }
        });
    } catch (e) {
        console.error("[INTEGRITY CHECK]", e);
        return res.status(500).json({ error: "Vote integrity check failed: " + e.message });
    }
});

app.post("/verify", loginLimiter, loginFailLimiter, async (req, res) => {
    if (!(await verifyCaptcha(req.body.captchaToken))) {
        return res.status(403).json({ error: "Captcha verification failed" });
    }

    try {
        const lvn = sanitizeInput(req.body.lvn || '');
        const code = sanitizeInput(req.body.code || '');

        if (!lvn || !code) {
            return res.status(400).json({ error: "Missing credentials." });
        }

        const hashedLVN = hashLVN(lvn);

        // Cheap in-memory lock check first: a locked LVN costs no Firestore reads.
        if (getLoginLock(hashedLVN)) {
            return res.status(429).json({ error: "Too many failed attempts. Please wait a few minutes and try again." });
        }

        const deviceFingerprint = getAssistedDeviceFingerprint(req);
        const assistedDeviceFingerprints = getAssistedDeviceFingerprintCandidates(req);

        const deviceRef = db.collection("device_tracking").doc(deviceFingerprint);
        const assistedDeviceRefs = assistedDeviceFingerprints.map((fingerprint) => db.collection("activated_devices").doc(fingerprint));
        const [deviceSnap, ...assistedDeviceSnaps] = await Promise.all([
            deviceRef.get(),
            ...assistedDeviceRefs.map((ref) => ref.get())
        ]);

        if (deviceSnap.exists) {
            const usedLvns = deviceSnap.data().lvns || [];

            if (!usedLvns.includes(hashedLVN)) {
                if (usedLvns.length >= 10) {
                    return res.status(403).json({
                        error: "Device Limit Reached: Maximum 10 voters allowed per device."
                    });
                }
            }
        }

        // ✅ Fetch Firestore config (activeGrade, endTime, etc.) and RTDB status in parallel
        const [settingsSnap, rtdbStatusSnap] = await Promise.all([
            db.collection("settings").doc("electionStatus").get(),
            rtdb.ref("status").once("value")
        ]);
        const settingsData = settingsSnap.data() || {};

        // ✅ isLive and isQueue are authoritative from RTDB only
        const rtdbStatus = rtdbStatusSnap.val() || {};
        const isLive = rtdbStatus.isLive === true;
        const isQueue = rtdbStatus.isQueue === true;
        const isMockElectionLogin = rtdbStatus.isMockElection === true;
        let assistedDeviceData = null;
        let assistedDeviceExpiry = new Date(0);
        for (const assistedDeviceSnap of assistedDeviceSnaps) {
            if (!assistedDeviceSnap.exists) continue;
            const candidateData = assistedDeviceSnap.data() || {};
            const candidateExpiry = candidateData.expiresAt?.toDate ? candidateData.expiresAt.toDate() : new Date(candidateData.expiresAt || 0);
            if (candidateData.queueBypass === true && isActiveAssistedDeviceData(candidateData, candidateExpiry, req)) {
                assistedDeviceData = candidateData;
                assistedDeviceExpiry = candidateExpiry;
                break;
            }
        }
        let hasQueueBypassDevice = !!assistedDeviceData;

        if (!hasQueueBypassDevice) {
            const sharedSession = await materializeSharedPcVotingSessionForRequest(req);
            if (sharedSession?.data?.queueBypass === true) {
                assistedDeviceData = sharedSession.data;
                assistedDeviceExpiry = sharedSession.expiresAt;
                hasQueueBypassDevice = true;
            }
        }

        const voterRef = db.collection("voters").doc(hashedLVN);
        const voterSnap = await voterRef.get();

        if (!voterSnap.exists) {
            recordFailedLogin(hashedLVN);
            return res.status(401).json({ error: "Invalid Credentials." });
        }

        const d = voterSnap.data();
        const inputCode = code.toUpperCase();

        const isCodeValid = await bcrypt.compare(inputCode, d.code);

        if (!isCodeValid) {
            recordFailedLogin(hashedLVN);
            await logSecurityEvent("FAILED_LOGIN", req, { reason: "Invalid code" });
            return res.status(401).json({ error: "Invalid Credentials." });
        }
        clearFailedLogin(hashedLVN);

        if (d.isMissed === true) {
            return res.status(403).json({
                error: "Voting Session Expired: You missed the cutoff time."
            });
        }

        if (d.isTrap === true) {
            await db.collection("security_logs").add({
                event: "HONEYTOKEN_USED",
                ip: req.ip || "Unknown",
                userAgent: req.headers["user-agent"] || "Unknown",
                timestamp: admin.firestore.FieldValue.serverTimestamp(),
                method: "LOGIN_ATTEMPT"
            });

            if (isMockElectionLogin) {
                const csrfToken = crypto.randomBytes(32).toString('hex');
                const jti = crypto.randomBytes(16).toString('hex');

                const sessionToken = jwt.sign(
                    {
                        uid: hashedLVN,
                        grade: d.grade,
                        role: "voter",
                        csrfToken,
                        jti,
                        isMockElection: true          // ← sentinel checked by /vote guard
                    },
                    SECRET,
                    { expiresIn: "60m" }
                );

                res.cookie("__session", sessionToken, {
                    httpOnly: true,
                    secure: true,
                    sameSite: "none",
                    path: "/",
                    maxAge: 60 * 60 * 1000
                });

                console.log(`[MOCK] ${hashedLVN.slice(0, 8)}... entered simulation`);

                return res.json({
                    success: true,
                    name: d.name,
                    grade: d.grade,
                    section: d.section || "",
                    csrfToken,
                    isQueue: false,   // No queue in mock mode
                    isMockElection: true
                });
            }

            const fakeToken = jwt.sign(
                { uid: hashedLVN, grade: "12", role: "shadow_realm" },
                SECRET,
                { expiresIn: "60m" }
            );

            return res.json({
                name: "JOHN DOE (TEST)",
                grade: "12",
                section: "TEST",
                token: fakeToken,
                csrfToken: ""
            });
        }

        const unifiedConfig = await getUnifiedElectionConfig(false);
        const nowMs = Date.now();
        const loginAuth = ElectionMgmt.authorizeVoterLogin({
            config: unifiedConfig,
            voter: { exists: true, ...d },
            nowMs
        });

        if (!loginAuth.allowed) {
            if (loginAuth.code === "ALREADY_VOTED") {
                if (isQueue) {
                    setImmediate(async () => {
                        try {
                            const userGrade = d.grade || settingsData.activeGrade;
                            if (userGrade) {
                                await rtdb.ref(`queue/sessionG${userGrade}/users/${hashedLVN}`).remove();
                            }
                        } catch (err) {
                            console.error("Failed to cleanup voted user from queue:", err);
                        }
                    });
                }
                await logSecurityEvent("DUPLICATE_VOTE_ATTEMPT", req, { hashedLVN });
            }
            return res.status(loginAuth.status).json({ error: loginAuth.error, code: loginAuth.code });
        }

        const activeGrade = unifiedConfig.operational.activeGrade;

        // isQueue already derived from RTDB above
        if (isQueue && !hasQueueBypassDevice) {
            await joinQueue(hashedLVN, d.grade || activeGrade);
        }

        await deviceRef.set({
            lvns: admin.firestore.FieldValue.arrayUnion(hashedLVN),
            lastLogin: admin.firestore.FieldValue.serverTimestamp()
        }, { merge: true });

        // Per-student individual voting session time limit (persisted so refreshes cannot reset timer)
        const userRef = rtdb.ref(`activeSessions/${hashedLVN}`);
        const existingSessionSnap = await userRef.once("value");
        const existingSession = existingSessionSnap.exists() ? existingSessionSnap.val() : null;
        const limitMinutes = unifiedConfig.operational.votingTimeLimitMinutes || ElectionMgmt.DEFAULT_VOTING_TIME_LIMIT_MINUTES;
        let sessionStartedAtMs = nowMs;
        let sessionExpiresAtMs = nowMs + limitMinutes * 60 * 1000;

        if (existingSession && Number.isFinite(Number(existingSession.sessionExpiresAtMs))) {
            if (nowMs > Number(existingSession.sessionExpiresAtMs)) {
                return res.status(403).json({
                    error: "Your individual voting session time limit has expired.",
                    code: "SESSION_EXPIRED"
                });
            }
            sessionStartedAtMs = Number(existingSession.startedAt) || nowMs;
            sessionExpiresAtMs = Number(existingSession.sessionExpiresAtMs);
        }

        await userRef.set({
            startedAt: sessionStartedAtMs,
            lastSeenAt: nowMs,
            sessionExpiresAtMs
        });

        const csrfToken = crypto.randomBytes(32).toString('hex');
        const jti = crypto.randomBytes(16).toString("hex");
        const jwtTtlSeconds = Math.max(60, Math.ceil((sessionExpiresAtMs - nowMs) / 1000) + 300);

        const sessionToken = jwt.sign(
            {
                uid: hashedLVN,
                grade: d.grade,
                role: "voter",
                csrfToken,
                jti,
                sessionExpiresAtMs,
                queueBypass: hasQueueBypassDevice === true
            },
            SECRET,
            { expiresIn: jwtTtlSeconds }
        );

        res.cookie("__session", sessionToken, {
            httpOnly: true,
            secure: true,
            sameSite: "none",
            path: "/",
            maxAge: 60 * 60 * 1000
        });

        return res.json({
            success: true,
            name: d.name,
            grade: d.grade,
            section: d.section || "",
            csrfToken,
            isQueue: isQueue && !hasQueueBypassDevice,
            queueBypass: hasQueueBypassDevice,
            assistedDevice: hasQueueBypassDevice,
            assistedDeviceExpiresAt: hasQueueBypassDevice ? assistedDeviceExpiry.toISOString() : null,
            assistedDeviceTokenPreview: hasQueueBypassDevice ? (assistedDeviceData.tokenPreview || "----...----") : null,
            assistedDeviceName: hasQueueBypassDevice ? (assistedDeviceData.deviceName || "Representative Device") : null,
            assistedDeviceRepresentativeName: hasQueueBypassDevice ? (assistedDeviceData.representativeName || "Unknown Representative") : null,
            assistedDeviceFacultyDeviceNumber: hasQueueBypassDevice ? extractFacultyDeviceNumber(assistedDeviceData) : null,
            assistedDeviceBadgeType: hasQueueBypassDevice ? (assistedDeviceData.badgeType || "trusted_student_device") : null,
            assistedDeviceUseFor: hasQueueBypassDevice ? (assistedDeviceData.useFor || "") : null,
            assistedDeviceSharedPcLimit: hasQueueBypassDevice && assistedDeviceData.applyToOtherPcDevicesOnSameIp === true ? getSharedPcDeviceLimit(assistedDeviceData) : null,
            ...(isQueue && !hasQueueBypassDevice && { queueKey: hashedLVN })
        });

    } catch (e) {
        console.error("ERROR:", e);
        return res.status(500).json({ error: "Server error during verification." });
    }
});

const QUEUE_ACTIVE_LEASE_MS = 15 * 60 * 1000;
const queueEligibleSince = new Map(); // `${session}:${userId}` -> first time seen eligible

setInterval(async () => {
    const grades = ["G7", "G8", "G9", "G10", "G11", "G12"];
    const now = Date.now();
    for (const grade of grades) {
        const gradeKey = `session${grade}`;
        const queueRef = rtdb.ref(`queue/${gradeKey}`);
        const usersRef = queueRef.child("users");
        const servingRef = queueRef.child("servingUpTo");
        try {
            const [usersSnap, servingSnap] = await Promise.all([usersRef.once("value"), servingRef.once("value")]);
            const users = usersSnap.val() || {};
            const currentServingUpTo = Number(servingSnap.val() || QUEUE_MAX_ACTIVE);
            const updates = {};
            let evictedActiveSlots = 0;
            let remainingActiveCount = 0;

            for (const [userId, userData] of Object.entries(users)) {
                if (!userData) continue;
                const isEligibleActive = userData.status === "active" ||
                    (Number(userData.position) > 0 && Number(userData.position) <= currentServingUpTo);
                // The 15-minute lease must start when the voter becomes ACTIVE. Measuring from joinedAt
                // evicted anyone who had waited >15 min in line the moment their turn came.
                const eligKey = `${gradeKey}:${userId}`;
                if (isEligibleActive) {
                    if (!queueEligibleSince.has(eligKey)) queueEligibleSince.set(eligKey, Number(userData.activatedAt) || now);
                } else {
                    queueEligibleSince.delete(eligKey);
                }
                const eligibleSince = queueEligibleSince.get(eligKey) || now;
                const isExpiredActive = isEligibleActive && (now - eligibleSince > QUEUE_ACTIVE_LEASE_MS);
                if (isExpiredActive || userData.status === "done") queueEligibleSince.delete(eligKey);
                if (userData.status === "done") {
                    updates[userId] = null;
                } else if (isExpiredActive) {
                    updates[userId] = null;
                    evictedActiveSlots++;
                } else if (isEligibleActive) {
                    remainingActiveCount++;
                }
            }
            if (Object.keys(updates).length > 0) await usersRef.update(updates);
            if (evictedActiveSlots > 0) {
                await servingRef.transaction(curr =>
                    Math.max(Number(curr) || QUEUE_MAX_ACTIVE, QUEUE_MAX_ACTIVE) + evictedActiveSlots
                );
                console.log(`[QUEUE HEAL] Released ${evictedActiveSlots} abandoned slot(s) in ${gradeKey}`);
            }
            await queueRef.update({ activeCount: remainingActiveCount, maxActive: QUEUE_MAX_ACTIVE });
        } catch (err) {
            console.error(`Queue cleanup error for ${gradeKey}:`, err);
        }
    }
}, 60 * 1000);

function maskReceipt(receipt) {
    if (!receipt || typeof receipt !== "string" || receipt.length < 16) {
        return { mask: "***", hash: null };
    }
    const mask = receipt.substring(0, 4) + "⋯" + receipt.substring(receipt.length - 4);
    const hash = crypto.createHmac("sha256", RECEIPT_MASK_KEY)
        .update(receipt)
        .digest("hex")
        .substring(0, 16);
    return { mask, hash };
}

app.post("/verify-vote", rateLimit({
    windowMs: 60 * 1000,
    max: 20
}), async (req, res) => {
  try {
    const { receipt, verificationCode } = req.body;

    if (typeof receipt !== "string" || typeof verificationCode !== "string" ||
        !HEX64.test(receipt) || verificationCode.length > 64) {
        return res.status(400).json({ error: "Missing or invalid data" });
    }

    // The receipt is the document ID: a direct get, no query needed.
    const voteSnap = await db.collection("votes").doc(receipt).get();

    if (!voteSnap.exists || voteSnap.data().type === "REVOCATION") {
        return res.json({ found: false });
    }

    const vote = voteSnap.data();

    const expectedCode = crypto.createHash("sha256")
        .update(receipt + stableStringify(vote.selections))
        .digest("hex")
        .substring(0, 12);

    if (verificationCode.length !== expectedCode.length) {
        return res.json({ found: true, contentMatches: false });
    }

    const cleanCode = verificationCode.trim().toLowerCase();

    const contentMatches = crypto.timingSafeEqual(
        Buffer.from(expectedCode),
        Buffer.from(cleanCode)
    );

    res.json({
        found: true,
        contentMatches
    });
  } catch (e) {
    console.error("[VERIFY-VOTE]", e.message);
    res.status(500).json({ error: "Verification failed" });
  }
});

function stableStringify(obj) {
    if (obj === null || typeof obj !== "object") {
        return JSON.stringify(obj);
    }

    if (Array.isArray(obj)) {
        return "[" + obj.map(stableStringify).join(",") + "]";
    }

    const keys = Object.keys(obj).sort();
    return "{" + keys.map(key => {
        return JSON.stringify(key) + ":" + stableStringify(obj[key]);
    }).join(",") + "}";
}

app.post("/vote", requireAuth, requireRole("voter"), voteLimiter, verifyCSRF, async (req, res) => {
    try {
        if (req.user?.isMockElection === true || liveSystemStatus.isMockElection === true) {
            return res.status(403).json({ error: "Live voting disabled during mock election." });
        }

        const hashedLVN = req.user.uid;
        const grade = String(req.user.grade);
        const { selections, timestamp, nonce } = req.body; // client-supplied ballotId is ignored (audit S3)

        if (!selections || typeof selections !== "object") {
            return res.status(400).json({ error: "Invalid ballot format." });
        }
        if (typeof timestamp !== "number" || Math.abs(Date.now() - timestamp) > 600000) {
            return res.status(400).json({ error: "Request expired. Please check your device clock." });
        }
        if (!nonce || typeof nonce !== "string" || nonce.length < 20) {
            return res.status(400).json({ error: "Invalid security nonce." });
        }
        const unifiedConfig = await getUnifiedElectionConfig(false);
        const nowMs = Date.now();
        // Verify authoritative server-side individual session expiration from RTDB if present
        const activeSessSnap = await rtdb.ref(`activeSessions/${hashedLVN}`).once("value");
        const activeSessData = activeSessSnap.exists() ? activeSessSnap.val() : null;
        const authoritativeExpiresAtMs = activeSessData && Number.isFinite(Number(activeSessData.sessionExpiresAtMs))
            ? Number(activeSessData.sessionExpiresAtMs)
            : Number(req.user.sessionExpiresAtMs);

        const preAuth = ElectionMgmt.authorizeBallotSubmission({
            config: unifiedConfig,
            voter: { exists: true, grade, hasVoted: false, isTrap: false, isMissed: false },
            session: {
                expiresAtMs: authoritativeExpiresAtMs,
                isMockElection: req.user?.isMockElection === true
            },
            submissionMode: req.user?.isMockElection === true ? "MOCK" : "OFFICIAL",
            nowMs
        });
        if (!preAuth.allowed) {
            return res.status(preAuth.status).json({ error: preAuth.error, code: preAuth.code });
        }

        const validatedSelections = await validateSelections(selections, grade);
        const canonicalSelections = stableStringify(validatedSelections);
        // Keyed retry key (HMAC). The old unkeyed sha256(voter + selections) could be brute-forced
        // from the voters collection to recover each voter's choices (audit S1).
        const retryKey = ballotRetryKey(hashedLVN, canonicalSelections);

        // Random shard: the shard used to be derived from the voter ID, which leaked 6 bits of
        // identity into every ballot (audit S4). Throughput is unchanged (uniform spread).
        const shardIndex = crypto.randomInt(SHARD_COUNT);
        const shardId = `chain_shard_${String(shardIndex).padStart(2, "0")}`;

        const voterRef = db.collection("voters").doc(hashedLVN);
        const chainRef = db.collection("_meta").doc(shardId);
        const nonceKey = crypto.createHash("sha256").update(`${nonce}:${hashedLVN}`).digest("hex");
        const nonceRef = db.collection("used_nonces").doc(nonceKey);
        const recoveryRef = db.collection("receipt_recovery").doc(hashedLVN);

        if (liveSystemStatus.isQueue === true && !req.user.queueBypass) {
            const [qSnap, servingSnap, existingRecoverySnap] = await Promise.all([
                rtdb.ref(`queue/sessionG${grade}/users/${hashedLVN}`).once("value"),
                rtdb.ref(`queue/sessionG${grade}/servingUpTo`).once("value"),
                recoveryRef.get()
            ]);
            const isIdempotentRetry =
                existingRecoverySnap.exists &&
                existingRecoverySnap.data()?.ballotKey === retryKey;

            if (!isIdempotentRetry) {
                const qUser = qSnap.val();
                const servingUpTo = servingSnap.val() || QUEUE_MAX_ACTIVE;
                if (!qUser || (qUser.status !== "active" && qUser.position > servingUpTo)) {
                    return res.status(403).json({ error: "Please wait for your turn." });
                }
            }
        }

        EBTelemetry.vote.submitted++;
        EBTelemetry.vote.updatedAt = Date.now();
        const voteResult = await db.runTransaction(async (t) => {
            const [voterDoc, chainDoc, nonceDoc, recoveryDoc] = await Promise.all([
                t.get(voterRef),
                t.get(chainRef),
                t.get(nonceRef),
                t.get(recoveryRef)
            ]);

            if (!voterDoc.exists) throw new Error("VOTER_NOT_FOUND");

            // IDEMPOTENT CONNECTION-LOSS RECOVERY:
            // If the previous request committed in Firestore but the response dropped, return the saved receipt!
            if (voterDoc.data().hasVoted === true) {
                if (recoveryDoc.exists && recoveryDoc.data().ballotKey === retryKey &&
                    (recoveryDoc.data().expiresAt?.toMillis?.() || 0) > Date.now()) {
                    const saved = openSealedJson(recoveryDoc.data().sealed);
                    if (saved?.receipt) {
                        return { receipt: saved.receipt, hash: saved.hash, shardId: saved.shardId, replayed: true };
                    }
                }
                throw new Error("ALREADY_VOTED");
            }

            if (nonceDoc.exists) throw new Error("DUPLICATE_NONCE");

            const prevHash = chainDoc.exists ? chainDoc.data().hash : `GENESIS_${shardId}`;
            const prevCount = chainDoc.exists ? (chainDoc.data().count || 0) : 0;
            const receipt = crypto.randomBytes(32).toString("hex");
            const sequence = prevCount + 1;

            const currentHash = crypto.createHash("sha256")
                .update(receipt + prevHash + canonicalSelections)
                .digest("hex");

            const voteRef = db.collection("votes").doc(receipt);

            // 1. Write ANONYMOUS ballot (No voterId, no link to voters doc)
            t.set(voteRef, {
                selections: validatedSelections,
                grade,
                createdAt: admin.firestore.FieldValue.serverTimestamp(),
                receipt,
                shardId,
                hash: currentHash,
                prevHash,
                sequence
            });

            // 2. Mark voter as voted WITHOUT storing plaintext receipt on voter doc (Preserves Ballot Secrecy)
            // - votedAt is bucketed (15 min) so it cannot be matched to the ballot's exact createdAt.
            // - ballotCommit is an HMAC that lets an admin PROVE a receipt belongs to this voter, but it
            //   does not reveal which ballot is theirs. It replaces lastBallotId (audit S1).
            t.update(voterRef, {
                hasVoted: true,
                votedAt: coarseTimestamp(),
                ballotCommit: receiptCommitment(hashedLVN, receipt)
            });

            // 3. Short-lived retry record. The receipt is AES-GCM sealed with a server-only key, so a
            //    database reader can no longer map voter -> receipt -> ballot (audit S2). TTL 15 min.
            t.set(recoveryRef, {
                ballotKey: retryKey,
                sealed: sealJson({ receipt, hash: currentHash, shardId }),
                expiresAt: admin.firestore.Timestamp.fromMillis(Date.now() + RECOVERY_TTL_MS)
            });

            // 4. Burn nonce inside the transaction & update shard head
            t.set(nonceRef, { usedAt: admin.firestore.FieldValue.serverTimestamp() });
            t.set(chainRef, {
                hash: currentHash,
                count: sequence,
                updatedAt: admin.firestore.FieldValue.serverTimestamp()
            });

            return { receipt, hash: currentHash, shardId, replayed: false };
        });

        EBTelemetry.push("dbw", true);
        EBTelemetry.vote.confirmed++;
        EBTelemetry.vote.updatedAt = Date.now();
        if (!voteResult.replayed) {
            lastVoteCommittedAt = Date.now();
            // Update in-memory dashboard immediately
            incrementDashboardMemory(validatedSelections, grade);
            if (GlobalCache.dashboard?.stats) {
                GlobalCache.dashboard.stats.voted = (GlobalCache.dashboard.stats.voted || 0) + 1;
                if (GlobalCache.dashboard.stats.grades?.[grade]) {
                    GlobalCache.dashboard.stats.grades[grade].voted++;
                }
                if (GlobalCache.dashboard.stats.total > 0) {
                    GlobalCache.dashboard.stats.percentage = (
                        (GlobalCache.dashboard.stats.voted / GlobalCache.dashboard.stats.total) * 100
                    ).toFixed(1);
                }
            }
            markDashboardDirty();

            // Asynchronous RTDB status & queue advancement (Never fails HTTP response if RTDB blips)
            setImmediate(async () => {
                try {
                    await Promise.all([
                        updateVoterStatusInRTDB(hashedLVN, {
                            hasVoted: true,
                            isMissed: false,
                            integrityStatus: "VALID"
                        }),
                        rtdb.ref(`activeSessions/${hashedLVN}`).remove(),
                        liveSystemStatus.isQueue === true ? releaseQueueSlot(hashedLVN, grade) : Promise.resolve()
                    ]);
                } catch (err) {
                    console.error("[POST-VOTE RTDB SYNC]", err.message);
                }
            });
        }

        return res.json({
            success: true,
            receipt: voteResult.receipt,
            hash: voteResult.hash,
            shardId: voteResult.shardId,
            replayed: voteResult.replayed
        });

    } catch (e) {
        if (e.message === "ALREADY_VOTED") return res.status(403).json({ error: "Already voted.", code: "ALREADY_VOTED" });
        if (e.message === "DUPLICATE_NONCE") return res.status(409).json({ error: "Duplicate request detected." });
        if (/^Please vote for |not authorised|Multiple selections|Too many|Duplicate|Invalid/.test(e.message)) {
            return res.status(400).json({ error: e.message });
        }
        console.error("Vote error:", e);
        return res.status(500).json({ error: "System failed to record vote." });
    }
});

let aggregateMismatchStreak = 0;

async function verifyAggregateConsistency() {
    try {
        // The dashboard flushes every 30 s; comparing during that window raised false critical alerts.
        if (dashboardDirty || dashboardSaving || Date.now() - lastVoteCommittedAt < 45000) {
            return { valid: true, skipped: true };
        }

        // Count queries are billed per 1000 index entries, not per document.
        const [totalSnap, revocationSnap, votedSnap] = await Promise.all([
            db.collection("votes").count().get(),
            db.collection("votes").where("type", "==", "REVOCATION").count().get(),
            db.collection("voters").where("hasVoted", "==", true).count().get()
        ]);

        // Each revocation record cancels exactly one ballot, so it removes two docs from the live count.
        const realVotes = totalSnap.data().count - 2 * revocationSnap.data().count;
        const realVoted = votedSnap.data().count;

        const aggSnap = await db.collection("aggregates").doc("dashboard").get();
        if (!aggSnap.exists) throw new Error("Aggregate missing");
        const aggVotes = aggSnap.data().stats?.voted || 0;

        if (aggVotes !== realVotes || aggVotes !== realVoted) {
            aggregateMismatchStreak++;
            lastAggregateCheck = { valid: false, at: Date.now() };
            // Alert only when the mismatch persists across two quiet checks.
            if (aggregateMismatchStreak >= 2) {
                await createAlert(
                    "vote_integrity",
                    "critical",
                    "Aggregate Mismatch Detected",
                    "Dashboard data does not match actual votes.",
                    { aggregateVotes: aggVotes, actualVotes: realVotes, actualVoters: realVoted }
                );
            }
            return { valid: false, aggVotes, realVotes, confirmed: aggregateMismatchStreak >= 2 };
        }

        aggregateMismatchStreak = 0;
        lastAggregateCheck = { valid: true, at: Date.now() };
        return { valid: true };

    } catch (e) {
        console.error("Aggregate verification failed:", e);
        return { valid: false, error: e.message };
    }
}

// Debounced rebuild used after resets (a rebuild reads every ballot).
let rebuildTimer = null;
function scheduleAggregateRebuild(delayMs = 30000) {
    if (rebuildTimer) return;
    rebuildTimer = setTimeout(async () => {
        rebuildTimer = null;
        try { await rebuildAggregates(); } catch (e) { console.error("[AGGREGATE] scheduled rebuild failed:", e); }
    }, delayMs);
}

async function rebuildAggregates() {
    console.log("🔧 Rebuilding aggregates with canonical Array schema...");
    if (Object.keys(GlobalCache.candidates || {}).length === 0) {
        await refreshLocalCandidates();
    }
    if (!Array.isArray(VotersStaticCache.data) || VotersStaticCache.data.length === 0) {
        await loadVotersStaticCache();
    }

    const stats = { total: 0, voted: 0, percentage: "0.0", grades: {} };
    for (const voter of VotersStaticCache.data) {
        const g = String(voter.grade || "Unknown");
        if (!stats.grades[g]) stats.grades[g] = { total: 0, voted: 0, missed: 0 };
        stats.total++;
        stats.grades[g].total++;
        if (LiveVoterStatus?.[voter.id]?.isMissed) stats.grades[g].missed++;
    }

    const leaderboard = {};
    const candidateLookup = {};
    for (const [pos, list] of Object.entries(GlobalCache.candidates || {})) {
        leaderboard[pos] = (list || []).map((c) => {
            const row = {
                id: String(c.id),
                name: c.name,
                party: c.party,
                hash: c.hash || hashCandidateId(c.id),
                votes: 0,
                breakdown: {}
            };
            candidateLookup[`${pos}:${c.id}`] = row;
            return row;
        });
    }

    const votesSnap = await db.collection("votes").get();
    const revokedReceipts = new Set();
    votesSnap.forEach((doc) => {
        const v = doc.data();
        if (v.type === "REVOCATION" && v.targetReceipt) revokedReceipts.add(v.targetReceipt);
    });

    votesSnap.forEach((doc) => {
        const v = doc.data();
        if (v.type === "REVOCATION" || revokedReceipts.has(v.receipt)) return;

        const grade = String(v.grade || "Unknown");
        stats.voted++;
        if (!stats.grades[grade]) stats.grades[grade] = { total: 0, voted: 0, missed: 0 };
        stats.grades[grade].voted++;

        for (const [pos, rawSel] of Object.entries(v.selections || {})) {
            const ids = Array.isArray(rawSel) ? rawSel : [rawSel];
            for (const cid of ids) {
                const row = candidateLookup[`${pos}:${cid}`];
                if (row) {
                    row.votes++;
                    const gKey = `votes_${grade}`;
                    row.breakdown[gKey] = (row.breakdown[gKey] || 0) + 1;
                }
            }
        }
    });

    if (stats.total > 0) {
        stats.percentage = ((stats.voted / stats.total) * 100).toFixed(1);
    }
    for (const pos of Object.keys(leaderboard)) {
        leaderboard[pos].sort((a, b) => (b.votes || 0) - (a.votes || 0));
    }

    GlobalCache.dashboard = {
        isLive: liveSystemStatus?.isLive === true,
        stats,
        leaderboard
    };
    GlobalCache.timestamps.results = new Date().toISOString();
    await saveAggregateDashboard();
    return GlobalCache.dashboard;
}

let aggregateTick = 0;
setInterval(async () => {
    try {
        // Off-hours the system is idle: check every 10th minute instead of every minute.
        aggregateTick++;
        const idle = liveSystemStatus.isLive !== true && Date.now() - lastVoteCommittedAt > 10 * 60 * 1000;
        if (idle && aggregateTick % 10 !== 0) return;

        const result = await verifyAggregateConsistency();

        if (!result.valid && !result.error && result.confirmed) {
            const now = Date.now();
            if (now - lastAggregateRebuildAt < AGGREGATE_REBUILD_COOLDOWN_MS) return;
            lastAggregateRebuildAt = now;
            console.log('[AGGREGATE] Mismatch confirmed after cooldown - rebuilding...');
            await rebuildAggregates();
        }
    } catch (e) {
        console.error('[AGGREGATE] Consistency check error:', e);
    }
}, 60000);

app.post("/submit-review", submitReviewLimiter, submissionLimiter, requireAuth, async (req, res) => {
    const submitToken = req.headers["x-submit-token"] || req.body._submitToken;
    if (!verifySubmitToken(submitToken, req.user.jti)) {
        return res.status(403).json({ error: "Unauthorized: Invalid session token." });
    }
    const grade = sanitizeInput(req.body.grade || '');
    const section = sanitizeInput(req.body.section || '');
    const encoder = sanitizeInput(req.body.encoder || '');
    const names = Array.isArray(req.body.names) ? req.body.names.map(n => sanitizeInput(n)) : [];
    if (!grade || isNaN(parseInt(grade))) {
        return res.status(400).json({ error: "Invalid grade value." });
    }
    if (!section || !section.trim()) {
        return res.status(400).json({ error: "Section is required." });
    }
    if (!encoder || !encoder.trim()) {
        return res.status(400).json({ error: "Encoder name is required." });
    }
    if (!names || !Array.isArray(names)) {
        return res.status(400).json({ error: "Invalid input format" });
    }
    try {
        const settingsSnap = await db.collection("settings").doc("electionStatus").get();
        if (settingsSnap.exists) {
            const data = settingsSnap.data();
            if (data.submissionTimer) {
                const now = new Date();
                let deadline;
                if (data.submissionTimer._seconds) {
                    deadline = new Date(data.submissionTimer._seconds * 1000);
                } else {
                    deadline = new Date(data.submissionTimer);
                }
                if (now > deadline) {
                    return res.status(403).json({ error: "SESSION_EXPIRED", message: "The submission deadline has passed." });
                }
            }
        }
        const now = new Date();
        const currentYear = now.getFullYear();
        const startYear = now.getMonth() < 5 ? currentYear - 1 : currentYear;
        const sy = `${startYear}-${startYear + 1}`;
        const cleanSection = section.toUpperCase();
        const submissionPayload = {
            grade: String(grade),
            section: cleanSection,
            encoder: encoder,
            names: names.map(n => n.toUpperCase()),
            status: "PENDING",
            submittedAt: admin.firestore.FieldValue.serverTimestamp(),
            schoolYear: sy
        };
        await db.collection("forms").doc(sy).collection("submissions").add(submissionPayload);
        res.json({ success: true, message: `List for Grade ${grade} - ${cleanSection} (S.Y. ${sy}) submitted for verification.` });
    } catch (e) {
        res.status(500).json({ error: "Failed to submit list for review." });
    }
});

async function sendEmailViaEmailJS(templateParams, templateIdOverride = null) {
    const serviceId = process.env.EMAILJS_SERVICE_ID;
    const templateId = templateIdOverride || process.env.EMAILJS_TEMPLATE_ID;
    const publicKey = process.env.EMAILJS_PUBLIC_KEY;
    const privateKey = process.env.EMAILJS_PRIVATE_KEY;
    if (!serviceId || !templateId || !publicKey) {
        return { sent: false, skipped: true, reason: "EmailJS not configured." };
    }
    const payload = {
        service_id: serviceId,
        template_id: templateId,
        user_id: publicKey,
        template_params: templateParams || {}
    };
    if (privateKey) payload.accessToken = privateKey;
    await axios.post("https://api.emailjs.com/api/v1.0/email/send", payload, {
        headers: { "Content-Type": "application/json" },
        timeout: 10000
    });
    return { sent: true };
}

function formatRoleLabel(role) {
    if (role === "superadmin") return "Super Administrator";
    if (role === "election_officer") return "Encoder";
    return "Election Administrator";
}

// --- ONE-TIME ADMIN INVITATION AUTHORIZATION ---
app.get("/invite/accept", (req, res) => {
    const t = String(req.query?.token || "").trim();
    return res.redirect("/accept-invite.html" + (t ? "?token=" + encodeURIComponent(t) : ""));
});

app.get("/invite/verify", async (req, res) => {
    try {
        const rawToken = String(req.query?.token || "").trim();
        if (!rawToken || rawToken.length < 32) {
            return res.status(400).json({ valid: false, code: "INVALID_TOKEN", error: "Missing or malformed invitation token." });
        }
        const tokenHash = crypto.createHash("sha256").update(rawToken).digest("hex");
        const snap = await db.collection("admin_invitations").doc(tokenHash).get();
        if (!snap.exists) {
            return res.status(404).json({ valid: false, code: "NOT_FOUND", error: "This invitation link is invalid or does not exist." });
        }
        const data = snap.data() || {};
        if (data.used === true || data.status === "ACCEPTED") {
            return res.status(410).json({ valid: false, code: "ALREADY_USED", error: "This one-time invitation link has already been used." });
        }
        const expMs = data.expiresAt?.toDate ? data.expiresAt.toDate().getTime() : new Date(data.expiresAt || 0).getTime();
        if (!expMs || Date.now() > expMs) {
            return res.status(410).json({ valid: false, code: "EXPIRED", error: "This invitation link has expired. Ask a Super Admin to send a new invitation." });
        }
        res.set("Cache-Control", "no-store");
        return res.json({
            valid: true,
            name: data.name || "",
            email: data.email || "",
            role: data.role || "admin",
            schoolName: data.schoolName || "",
            organization: data.organization || "",
            expiresAt: new Date(expMs).toISOString()
        });
    } catch (err) {
        return res.status(500).json({ valid: false, error: "Unable to verify invitation token." });
    }
});

app.post("/invite/accept", async (req, res) => {
    try {
        const rawToken = String(req.body?.token || "").trim();
        const password = String(req.body?.password || "");
        const captchaToken = String(req.body?.captchaToken || "").trim();
        if (!rawToken || rawToken.length < 32) {
            return res.status(400).json({ error: "Missing or malformed invitation token." });
        }
        if (password.length < 8) {
            return res.status(400).json({ error: "Password must be at least 8 characters long." });
        }
        if (!captchaToken || !(await verifyCaptcha(captchaToken))) {
            return res.status(400).json({ error: "Please complete the Cloudflare verification challenge." });
        }
        const tokenHash = crypto.createHash("sha256").update(rawToken).digest("hex");
        const invRef = db.collection("admin_invitations").doc(tokenHash);

        let invData = null;
        await db.runTransaction(async (tx) => {
            const snap = await tx.get(invRef);
            if (!snap.exists) {
                const e = new Error("This invitation link is invalid.");
                e.statusCode = 404; throw e;
            }
            const d = snap.data() || {};
            if (d.used === true || d.status === "ACCEPTED") {
                const e = new Error("This one-time invitation link has already been used.");
                e.statusCode = 410; throw e;
            }
            const expMs = d.expiresAt?.toDate ? d.expiresAt.toDate().getTime() : new Date(d.expiresAt || 0).getTime();
            if (!expMs || Date.now() > expMs) {
                const e = new Error("This invitation link has expired.");
                e.statusCode = 410; throw e;
            }
            invData = d;
            tx.update(invRef, {
                used: true,
                status: "ACCEPTED",
                usedAt: admin.firestore.FieldValue.serverTimestamp(),
                usedIp: req.ip || null
            });
        });

        let userRecord = null;
        try {
            userRecord = await admin.auth().getUserByEmail(invData.email);
            userRecord = await admin.auth().updateUser(userRecord.uid, {
                password,
                emailVerified: true,
                displayName: invData.name || userRecord.displayName || undefined
            });
        } catch (lookupErr) {
            if (lookupErr.code !== "auth/user-not-found") throw lookupErr;
            userRecord = await admin.auth().createUser({
                email: invData.email,
                password,
                displayName: invData.name || undefined,
                emailVerified: true
            });
        }

        const roleExpiresAt = Date.now() + 365 * 24 * 60 * 60 * 1000;
        await admin.auth().setCustomUserClaims(userRecord.uid, {
            role: invData.role || "admin",
            admin: invData.role === "admin" || invData.role === "superadmin",
            roleExpiresAt
        });

        await invRef.set({ uid: userRecord.uid, roleExpiresAt: new Date(roleExpiresAt) }, { merge: true }).catch(() => {});

        const origin = req.headers.origin || `${req.protocol}://${req.get("host")}`;
        let emailResult = { sent: false };
        try {
            emailResult = await sendEmailViaEmailJS({
                to_email: invData.email,
                to_name: invData.name || "Administrator",
                assigned_role: formatRoleLabel(invData.role),
                organization: invData.organization || "",
                school_name: invData.schoolName || "",
                login_url: `${origin}/admin-1%20copy.html`,
                subject: "Your E-Boto Administrator Account is Active",
                message: `Your administrator account (${invData.email}) is now active as ${formatRoleLabel(invData.role)}.`
            }, process.env.EMAILJS_WELCOME_TEMPLATE_ID || process.env.EMAILJS_TEMPLATE_ID);
        } catch (mailErr) {
            console.warn("[EmailJS] Welcome email failed:", mailErr.message);
            emailResult = { sent: false, error: mailErr.message };
        }

        await db.collection("admin_audit").add({
            action: "ACCEPT_ADMIN_INVITE",
            adminId: userRecord.uid,
            adminEmail: invData.email || null,
            newValue: { role: invData.role, email: invData.email, emailSent: emailResult.sent === true },
            ip: req.ip || null,
            createdAt: admin.firestore.FieldValue.serverTimestamp()
        }).catch(() => {});

        return res.json({ success: true, uid: userRecord.uid, email: invData.email, role: invData.role, emailSent: emailResult.sent === true });
    } catch (err) {
        return res.status(err.statusCode || 500).json({ error: err.message || "Failed to activate administrator account." });
    }
});

// --- ADMIN ROUTES ---
app.get("/admin/users", requireAuth, requireRole("admin"), async (req, res) => {
    try {
        const listResult = await admin.auth().listUsers(100);
        // Exclude voter records, display accounts with email or assigned claims
        const adminAccounts = listResult.users.filter(u => u.email && (u.customClaims?.admin === true || u.customClaims?.role));
        res.json({ users: adminAccounts });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// Create Admin with Custom Claim
const ASSIGNABLE_ROLES = ["admin", "superadmin", "election_officer"];

app.post("/admin/users/invite-batch", requireAuth, requireRole("superadmin"), verifyCSRF, async (req, res) => {
    try {
        const list = Array.isArray(req.body?.invitations) ? req.body.invitations : [];
        if (list.length === 0) {
            return res.status(400).json({ error: "Provide at least 1 admin invitation." });
        }
        if (list.length > 10) {
            return res.status(400).json({ error: "Maximum of 10 invitations per batch." });
        }

        const roleMap = {
            superadmin: "superadmin",
            "super admin": "superadmin",
            admin: "admin",
            "election admin": "admin",
            election_officer: "election_officer",
            "election officer": "election_officer",
            encoder: "election_officer"
        };

        const seenEmails = new Set();
        const cleaned = [];
        for (let i = 0; i < list.length; i++) {
            const item = list[i] || {};
            const name = sanitizeInput(String(item.name || "")).trim();
            const email = String(item.email || "").trim().toLowerCase();
            const rawRole = String(item.role || "admin").trim().toLowerCase();
            const role = roleMap[rawRole];
            if (name.length < 2) {
                return res.status(400).json({ error: `Row ${i + 1}: Name must be at least 2 characters.` });
            }
            if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
                return res.status(400).json({ error: `Row ${i + 1}: Invalid email address.` });
            }
            if (!role || !ASSIGNABLE_ROLES.includes(role)) {
                return res.status(400).json({ error: `Row ${i + 1}: Invalid role.` });
            }
            if (seenEmails.has(email)) {
                return res.status(400).json({ error: `Duplicate email in batch: ${email}` });
            }
            seenEmails.add(email);
            cleaned.push({ name, email, role });
        }

        const results = [];
        let createdCount = 0;
        let skippedCount = 0;

        for (const inv of cleaned) {
            try {
                let existing = null;
                try {
                    existing = await admin.auth().getUserByEmail(inv.email);
                } catch (lookupErr) {
                    if (lookupErr.code !== "auth/user-not-found") throw lookupErr;
                }
                if (existing) {
                    skippedCount++;
                    results.push({ email: inv.email, name: inv.name, role: inv.role, status: "already_exists" });
                    continue;
                }

                const rawToken = crypto.randomBytes(32).toString("hex");
                const tokenHash = crypto.createHash("sha256").update(rawToken).digest("hex");
                const expiresAt = new Date(Date.now() + 30 * 60 * 1000);
                let instInfo = {};
                try { instInfo = await getInstitutionProfile(false); } catch (e) {}
                const origin = req.headers.origin || `${req.protocol}://${req.get("host")}`;
                const inviteUrl = `${origin}/accept-invite.html?token=${encodeURIComponent(rawToken)}`;

                await db.collection("admin_invitations").doc(tokenHash).set({
                    uid: null,
                    name: inv.name,
                    email: inv.email,
                    role: inv.role,
                    schoolName: instInfo?.profile?.schoolName || "",
                    organization: instInfo?.profile?.orgName || "",
                    tokenHash,
                    status: "PENDING",
                    used: false,
                    expiresAt,
                    invitedBy: req.user?.email || req.user?.uid || "superadmin",
                    createdAt: admin.firestore.FieldValue.serverTimestamp()
                });

                let emailSent = false;
                try {
                    const curYear = String(new Date().getFullYear());
                    const orgLabel = instInfo?.profile?.orgName || instInfo?.profile?.schoolName || "E-Boto";
                    const mailRes = await sendEmailViaEmailJS({
                        year: curYear,
                        fullName: inv.name,
                        email: inv.email,
                        to_email: inv.email,
                        role: formatRoleLabel(inv.role),
                        organization: orgLabel,
                        expiration_timer: "30 minutes from the time this email was sent",
                        INVITATION_TOKEN: rawToken,
                        invite_url: inviteUrl
                    }, process.env.EMAILJS_INVITE_TEMPLATE_ID || process.env.EMAILJS_TEMPLATE_ID);
                    emailSent = mailRes.sent === true;
                } catch (mailErr) {
                    console.warn("[EmailJS] Invite email failed:", mailErr.message);
                }

                createdCount++;
                results.push({ email: inv.email, name: inv.name, role: inv.role, status: "created", emailSent, expiresAt: expiresAt.toISOString() });
            } catch (rowErr) {
                skippedCount++;
                results.push({ email: inv.email, name: inv.name, role: inv.role, status: "error", error: rowErr.message });
            }
        }

        await logAdminAction(req, "BATCH_INVITE_ADMINS", { createdCount, skippedCount, emails: cleaned.map(x => x.email) });
        return res.json({ success: true, createdCount, skippedCount, results });
    } catch (err) {
        return res.status(500).json({ error: err.message || "Batch invitation failed." });
    }
});

app.post("/admin/users/create", requireAuth, requireRole("superadmin"), verifyCSRF, async (req, res) => {
    try {
        const { email, password, role } = req.body;
        if (!email || !password) return res.status(400).json({ error: "Email and password are required." });
        if (role && !ASSIGNABLE_ROLES.includes(role)) return res.status(400).json({ error: "Invalid role." });

        const user = await admin.auth().createUser({ email, password, emailVerified: true });
        await admin.auth().setCustomUserClaims(user.uid, {
            role: role || "admin",
            admin: role === "admin" || role === "superadmin"
        });

        await logAdminAction(req, "CREATE_ADMIN_USER", { email, role });
        res.json({ success: true, uid: user.uid });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// Update or Revoke Claims
app.post("/admin/users/set-role", requireAuth, requireRole("superadmin"), verifyCSRF, async (req, res) => {
    try {
        const { uid, role } = req.body;
        if (!uid) return res.status(400).json({ error: "User UID is required." });
        if (uid === req.user.uid) return res.status(400).json({ error: "You cannot change your own role." });
        if (role !== "revoke" && !ASSIGNABLE_ROLES.includes(role)) return res.status(400).json({ error: "Invalid role." });

        if (role === "revoke") {
            await admin.auth().setCustomUserClaims(uid, null);
        } else {
            await admin.auth().setCustomUserClaims(uid, {
                role,
                admin: role === "admin" || role === "superadmin"
            });
        }

        await logAdminAction(req, "UPDATE_USER_ROLE", { uid, role });
        res.json({ success: true });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// Delete Admin Account
app.post("/admin/users/delete", requireAuth, requireRole("superadmin"), verifyCSRF, async (req, res) => {
    try {
        const { uid } = req.body;
        if (!uid) return res.status(400).json({ error: "User UID is required." });
        if (uid === req.user.uid) return res.status(400).json({ error: "You cannot delete your own account." });

        await admin.auth().deleteUser(uid);
        await logAdminAction(req, "DELETE_ADMIN_USER", { uid });
        res.json({ success: true });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// --- ROOM ADVISERS / CLASSROOMS ---
function normalizeClassroomKey(grade, section) {
    const g = String(grade || "").replace(/^grade\s*/i, "").trim().toLowerCase();
    const s = String(section || "").trim().toLowerCase();
    return `${g}|${s}`;
}

async function computeClassroomStatsMap() {
    if (VotersStaticCache.data.length === 0) {
        while (VotersStaticCache.isLoading) {
            await new Promise(r => setTimeout(r, 25));
        }
        if (VotersStaticCache.data.length === 0) {
            await loadVotersStaticCache();
        }
    }
    const stats = Object.create(null);
    for (const v of VotersStaticCache.data) {
        const key = normalizeClassroomKey(v.grade, v.section);
        if (!stats[key]) stats[key] = { students: 0, voted: 0 };
        stats[key].students += 1;
        const s = LiveVoterStatus[v.id] || {};
        if (s.hasVoted === true || v.hasVoted === true) {
            stats[key].voted += 1;
        }
    }
    return stats;
}

app.get("/admin/advisers", requireAuth, requireRole("admin"), async (req, res) => {
    try {
        const [snap, statsMap] = await Promise.all([
            db.collection("room_advisers").get(),
            computeClassroomStatsMap()
        ]);
        const advisers = snap.docs.map((doc) => {
            const d = doc.data() || {};
            const st = statsMap[normalizeClassroomKey(d.grade, d.section)] || { students: 0, voted: 0 };
            return {
                id: doc.id,
                name: d.name || "",
                grade: d.grade || "",
                section: d.section || "",
                students: st.students,
                status: st.voted > 0 ? "ACTIVE" : "INACTIVE"
            };
        });
        advisers.sort((a, b) => String(a.grade || "").localeCompare(String(b.grade || "")) || String(a.section || "").localeCompare(String(b.section || "")) || String(a.name || "").localeCompare(String(b.name || "")));
        res.json({ advisers });
    } catch (err) {
        res.status(500).json({ error: err.message || "Failed to load room advisers." });
    }
});

app.post("/admin/advisers", requireAuth, requireRole("admin"), verifyCSRF, async (req, res) => {
    try {
        const name = sanitizeInput(req.body?.name || "").trim();
        const grade = sanitizeInput(req.body?.grade || "").trim();
        const section = sanitizeInput(req.body?.section || "").trim();

        if (!name || !grade || !section) {
            return res.status(400).json({ error: "Room adviser name, grade level, and section handled are required." });
        }

        const record = {
            name,
            grade,
            section,
            createdBy: req.user?.email || req.user?.uid || "admin",
            createdAt: admin.firestore.FieldValue.serverTimestamp()
        };
        const [ref, statsMap] = await Promise.all([
            db.collection("room_advisers").add(record),
            computeClassroomStatsMap()
        ]);
        const st = statsMap[normalizeClassroomKey(grade, section)] || { students: 0, voted: 0 };
        const status = st.voted > 0 ? "ACTIVE" : "INACTIVE";
        await logAdminAction(req, "REGISTER_CLASSROOM_ADVISER", { id: ref.id, name, grade, section });
        res.status(201).json({ success: true, adviser: { id: ref.id, name, grade, section, students: st.students, status } });
    } catch (err) {
        res.status(500).json({ error: err.message || "Failed to register classroom." });
    }
});

app.delete("/admin/advisers/:id", requireAuth, requireRole("admin"), verifyCSRF, async (req, res) => {
    try {
        const id = sanitizeInput(req.params.id || "").trim();
        if (!id) return res.status(400).json({ error: "Adviser ID is required." });
        await db.collection("room_advisers").doc(id).delete();
        await logAdminAction(req, "DELETE_CLASSROOM_ADVISER", { id });
        res.json({ success: true });
    } catch (err) {
        res.status(500).json({ error: err.message || "Failed to delete room adviser." });
    }
});

// --- CLOUDFLARE R2 IMMUTABLE BACKUPS ---
app.get("/admin/backups", requireAuth, requireRole("admin"), async (req, res) => {
    try {
        const snap = await db.collection("backup_history").orderBy("createdAtMs", "desc").limit(50).get();
        const backups = snap.docs.map((doc) => ({ id: doc.id, ...doc.data() }));
        res.json({
            r2Configured: isR2Configured(),
            bucket: isR2Configured() ? process.env.R2_BUCKET_NAME : null,
            backups,
            lastBackup: backups[0] || null
        });
    } catch (err) {
        res.status(500).json({ error: err.message || "Failed to load backup history." });
    }
});

app.post("/admin/backups", requireAuth, requireRole("admin"), verifyCSRF, async (req, res) => {
    try {
        if (!isR2Configured()) {
            return res.status(400).json({ error: "Cloudflare R2 is not configured. Set R2_ACCOUNT_ID, R2_ACCESS_KEY_ID, R2_SECRET_ACCESS_KEY, and R2_BUCKET_NAME in your server environment." });
        }
        const name = sanitizeInput(req.body?.name || "").trim() || `election-backup-${new Date().toISOString().slice(0, 10)}`;
        const include = "Full Investigative Snapshot";

        const { json, hash } = await createElectionBackup(db);
        const r2Res = await uploadToR2(json, hash, { name, include });
        const createdAtMs = Date.now();
        const expiresAtMs = createdAtMs + (30 * 24 * 60 * 60 * 1000);

        const docRef = await db.collection("backup_history").add({
            name,
            include,
            provider: "cloudflare-r2",
            key: r2Res.key,
            hash: r2Res.hash,
            sizeBytes: r2Res.sizeBytes,
            immutable: true,
            retainUntil: r2Res.retainUntil || new Date(expiresAtMs).toISOString(),
            expiresAtMs,
            createdBy: req.user?.email || req.user?.uid || "admin",
            createdAt: admin.firestore.FieldValue.serverTimestamp(),
            createdAtMs
        });

        await logAdminAction(req, "CREATE_IMMUTABLE_BACKUP", { id: docRef.id, name, include, key: r2Res.key, hash: r2Res.hash });
        res.status(201).json({
            success: true,
            backup: { id: docRef.id, name, include, provider: "cloudflare-r2", key: r2Res.key, hash: r2Res.hash, sizeBytes: r2Res.sizeBytes, immutable: true, retainUntil: r2Res.retainUntil || new Date(expiresAtMs).toISOString(), expiresAtMs, createdAtMs }
        });
    } catch (err) {
        res.status(500).json({ error: err.message || "Failed to create immutable R2 backup." });
    }
});

app.get("/admin/backups/:id/download", requireAuth, requireRole("admin"), async (req, res) => {
    try {
        const id = sanitizeInput(req.params.id || "").trim();
        const doc = await db.collection("backup_history").doc(id).get();
        if (!doc.exists) return res.status(404).json({ error: "Backup record not found." });
        const data = doc.data() || {};
        if (!data.key) return res.status(400).json({ error: "Backup object key missing." });
        const content = await downloadFromR2(data.key);
        const filename = `${String(data.name || "backup").replace(/[^a-zA-Z0-9._-]+/g, "-")}.enc.json`;
        res.setHeader("Content-Type", "application/json; charset=utf-8");
        res.setHeader("Content-Disposition", `attachment; filename="${filename}"`);
        res.send(content);
    } catch (err) {
        res.status(500).json({ error: err.message || "Failed to download backup from R2." });
    }
});

// ============================================================================
// 🛡️ QR RECOVERY INTEGRATION (spec v3)
// ============================================================================
const qrVault = QR.createVaultFromEnv({ db });
const qrKeyring = new QR.QrKeyring({
    db,
    vault: qrVault,
    audit: async (action, meta) => {
        try {
            await db.collection("admin_audit").add({
                action: String(action),
                adminId: null,
                adminEmail: (meta && meta.actor) || "system",
                meta: meta && typeof meta === "object" ? meta : {},
                createdAt: admin.firestore.FieldValue.serverTimestamp()
            });
        } catch (_) { }
    }
});

function requireSuperAdmin(req, res, next) {
    const role = String(req.user?.role || "").toLowerCase();
    if (!req.user || !(role === "superadmin" || role === "super")) {
        logSecurityEvent("UNAUTHORIZED_QR_KEY_ACCESS", req, { userRole: role || "none", path: req.originalUrl });
        return res.status(403).json({ success: false, error: "Forbidden: Super Admin only." });
    }
    next();
}

const qrService = new QR.QrRecoveryService({
    db,
    keyring: qrKeyring,
    getElectionStatus: () => {
        const cfg = unifiedElectionConfigCache;
        const isOpen = cfg
            ? ElectionMgmt.deriveElectionLifecycle(cfg, Date.now()).canVoteNow
            : (liveSystemStatus.isLive === true && liveSystemStatus.isPaused !== true);
        return {
            isLive: isOpen,
            isMock: cfg ? cfg.operational.isMockElection === true : (liveSystemStatus.isMockElection === true),
            endTimeMs: cfg?.schedule?.voting?.closesAtMs || Number(liveSystemStatus.endTime) || null,
            graceMs: GRACE_PERIOD_MS
        };
    },
    getCandidates: async () => {
        if (!GlobalCache.candidates || Object.keys(GlobalCache.candidates).length === 0) await refreshLocalCandidates();
        return { candidateMap: GlobalCache.candidates || {}, candidateHashMap: GlobalCache.candidateHashMap || {} };
    },
    getAllowedRepPos: getAllowedRepPositionForGrade,
    titleOf: getPositionTitle,
    // Runs INSIDE the module's Firestore transaction. Reads first, then writes. The ballot is stored
    // anonymously (same shape as POST /vote): no voter id, no recovery/credential/transaction reference,
    // and no adviser identity on the ballot document.
    ledgerWrite: async (t, { voterId, grade, selections }) => {
        const canonicalSelections = stableStringify(selections);
        const shardId = `chain_shard_${String(crypto.randomInt(SHARD_COUNT)).padStart(2, "0")}`;
        const chainRef = db.collection("_meta").doc(shardId);
        const chainDoc = await t.get(chainRef);
        const prevHash = chainDoc.exists ? chainDoc.data().hash : `GENESIS_${shardId}`;
        const sequence = (chainDoc.exists ? (chainDoc.data().count || 0) : 0) + 1;
        const receipt = crypto.randomBytes(32).toString("hex");
        const currentHash = crypto.createHash("sha256").update(receipt + prevHash + canonicalSelections).digest("hex");
        const masked = maskReceipt(receipt);
        t.set(db.collection("votes").doc(receipt), {
            selections, grade,
            submissionMode: "ASSISTED_QR_RECOVERY",
            votingStatus: "ASSISTED VOTED",
            createdAt: admin.firestore.FieldValue.serverTimestamp(),
            receipt, shardId, hash: currentHash, prevHash, sequence
        });
        t.update(db.collection("voters").doc(voterId), {
            hasVoted: true,
            votingStatus: "ASSISTED VOTED",
            integrityStatus: "ASSISTED VOTED",
            assistedVoted: true,
            votedAt: coarseTimestamp(),
            ballotCommit: receiptCommitment(voterId, receipt)
        });
        t.set(chainRef, { hash: currentHash, count: sequence, updatedAt: admin.firestore.FieldValue.serverTimestamp() });
        t.set(db.collection("immutable_audit").doc(), {
            event: "ASSISTED_VOTE_QR_RECOVERY", grade, votingStatus: "ASSISTED VOTED",
            receiptMask: masked.mask, blockHash: currentHash, shardId, sequence,
            timestamp: coarseTimestamp()
        });
        return { receipt, hash: currentHash, shardId, masked };
    },
    sealReceipt: sealJson,
    receiptExpiry: (ms) => admin.firestore.Timestamp.fromMillis(ms),
    afterCommit: async ({ voterId, grade, selections }) => {
        lastVoteCommittedAt = Date.now();
        incrementDashboardMemory(selections, grade);
        if (GlobalCache.dashboard?.stats) {
            GlobalCache.dashboard.stats.voted = (GlobalCache.dashboard.stats.voted || 0) + 1;
            if (GlobalCache.dashboard.stats.grades?.[grade]) GlobalCache.dashboard.stats.grades[grade].voted++;
            if (GlobalCache.dashboard.stats.total > 0) {
                GlobalCache.dashboard.stats.percentage = ((GlobalCache.dashboard.stats.voted / GlobalCache.dashboard.stats.total) * 100).toFixed(1);
            }
        }
        markDashboardDirty();
        const cachedVoter = VotersStaticCache.data.find(v => v.id === voterId);
        if (cachedVoter) { cachedVoter.hasVoted = true; cachedVoter.votingStatus = "ASSISTED VOTED"; cachedVoter.integrityStatus = "ASSISTED VOTED"; }
        LiveVoterStatus[voterId] = { hasVoted: true, isMissed: false, integrityStatus: "ASSISTED VOTED", votingStatus: "ASSISTED VOTED", updatedAt: coarseMillis() };
        setImmediate(async () => {
            try {
                await Promise.all([
                    rtdb.ref(`voterStatus/${voterId}`).set(LiveVoterStatus[voterId]),
                    rtdb.ref(`activeSessions/${voterId}`).remove(),
                    liveSystemStatus.isQueue === true ? releaseQueueSlot(voterId, grade) : Promise.resolve()
                ]);
            } catch (err) { console.error("[POST-RECOVERY RTDB SYNC]", err.message); }
        });
    }
});

QR.registerRoutes({
    app,
    service: qrService,
    keyring: qrKeyring,
    requireAuth,
    requireRole,
    requireQrRecoveryRole,
    requireSuperAdmin,
    verifyCSRF,
    limiter: voteLimiter,
    logAdminAction,
    isMock: () => liveSystemStatus.isMockElection === true,
    openSealed: openSealedJson,
    canIssue: async (req) => {
        const snap = await db.collection("voters").doc(req.user.uid).get();
        if (!snap.exists) return { ok: false, reason: "Voter record not found." };
        if (snap.data().hasVoted === true) return { ok: false, reason: "A ballot is already recorded for this voter." };
        if (liveSystemStatus.isLive !== true && liveSystemStatus.isMockElection !== true) return { ok: false, reason: "The election is not open." };
        return { ok: true };
    }
});

// Key ring bootstrap + scheduler (scheduled activation and annual rotation). Safe on multiple instances.
qrKeyring.ensureInitialized("system:startup")
    .then(() => console.log("[QR] signing key ring ready (vault: " + qrVault.name + ")"))
    .catch((e) => console.error("[QR] key ring initialisation failed:", e && e.message));
setInterval(() => { qrKeyring.tick().catch((e) => console.error("[QR] scheduler:", e && e.message)); }, 60 * 1000).unref();

app.use("/admin", requireAuth, requireRole("admin"), adminLimiter, (req, res, next) => {
    if (['POST', 'PUT', 'PATCH', 'DELETE'].includes(req.method)) {
        if (req.path === '/logout') return next();
        return verifyCSRF(req, res, next);
    }
    next();
});

app.get("/admin/voters", async (req, res) => {
    try {
        if (VotersStaticCache.data.length === 0) {
            while (VotersStaticCache.isLoading) {
                await new Promise(r => setTimeout(r, 25));
            }
            if (VotersStaticCache.data.length === 0) {
                await loadVotersStaticCache();
            }
        }

        const page = Math.max(1, parseInt(req.query.page || "1", 10));
        const limit = Math.min(100, Math.max(1, parseInt(req.query.limit || "50", 10)));

        const gradeFilter = sanitizeInput(req.query.grade || "ALL");
        const search = sanitizeInput((req.query.search || "").toLowerCase().trim());

        let filtered = VotersStaticCache.data;

        if (gradeFilter !== "ALL") {
            filtered = filtered.filter(v => String(v.grade) === String(gradeFilter));
        }

        if (search) {
            filtered = filtered.filter(v =>
                (v.name || "").toLowerCase().includes(search) ||
                (v.lvnLast4 || "").toLowerCase().includes(search) ||  // search by last 4 digits
                (v.section || "").toLowerCase().includes(search)
            );
        }

        const total = filtered.length;
        const totalPages = Math.ceil(total / limit) || 1;
        const safePage = Math.min(page, totalPages);
        const start = (safePage - 1) * limit;
        const slice = filtered.slice(start, start + limit);

        const voters = slice.map(v => {
            const s = LiveVoterStatus[v.id] || {};
            const accessCode = v.codeHash
                ? (decryptAccessCode(v.codeHash) || "ERROR")
                : null;

            return {
                id: v.id,
                lvnMasked: v.lvnMasked,          // "••••1234" — no plaintext LVN
                name: v.name,
                grade: v.grade,
                section: v.section,
                code: accessCode,
                hasVoted: s.hasVoted === true || v.hasVoted === true,
                isMissed: s.isMissed === true,
                integrityStatus: s.integrityStatus || v.integrityStatus || "PENDING",
                votingStatus: s.votingStatus || v.votingStatus || (s.integrityStatus === "ASSISTED VOTED" ? "ASSISTED VOTED" : (s.hasVoted ? "VOTED" : "PENDING")),
                addedAt: v.addedAt
            };
        });

        return res.json({
            voters,
            pagination: {
                page: safePage,
                limit,
                total,
                totalPages,
                hasNext: safePage < totalPages,
                hasPrev: safePage > 1
            },
            cacheAge: VotersStaticCache.lastUpdated
        });

    } catch (e) {
        console.error("GET /admin/voters error:", e);
        return res.status(500).json({ error: "Failed to fetch voters" });
    }
});

app.post("/admin/voters/cache-refresh", async (req, res) => {
    try {
        await invalidateVotersCache();
        await logAdminAction(req, "VOTER_CACHE_REFRESH", { count: VotersStaticCache.data.length });
        res.json({ success: true, count: VotersStaticCache.data.length, cachedAt: VotersStaticCache.lastUpdated });
    } catch (e) {
        res.status(500).json({ error: "Cache refresh failed" });
    }
});

app.get("/api/admin/voters/validation", requireAuth, requireRole("admin"), async (req, res) => {
    try {
        if (VotersStaticCache.data.length === 0) {
            while (VotersStaticCache.isLoading) {
                await new Promise(r => setTimeout(r, 25));
            }
            if (VotersStaticCache.data.length === 0) {
                await loadVotersStaticCache();
            }
        }

        const voters = Array.isArray(VotersStaticCache.data) ? VotersStaticCache.data : [];
        const normName = (s) => String(s || "").toUpperCase().replace(/[^A-Z0-9\s]/g, " ").replace(/\s+/g, " ").trim();

        const byName = new Map();
        const incomplete = [];
        const issueIds = new Set();

        for (const v of voters) {
            const live = LiveVoterStatus[v.id] || {};
            const hasVoted = live.hasVoted === true || v.hasVoted === true;
            const key = normName(v.name);
            if (key) {
                if (!byName.has(key)) byName.set(key, []);
                byName.get(key).push({ ...v, hasVoted });
            }

            const missing = [];
            if (!v.name || !String(v.name).trim()) missing.push("Missing name");
            const gNum = parseInt(String(v.grade || ""), 10);
            if (!Number.isFinite(gNum) || gNum < 7 || gNum > 12) missing.push("Missing grade");
            if (!v.section || !String(v.section).trim()) missing.push("Missing section");
            if (!v.codeHash) missing.push("Missing access code");
            if (!v.lvnLast4 || v.lvnLast4 === "????" || String(v.lvnLast4).length < 4) missing.push("Missing LVN");

            if (missing.length > 0) {
                issueIds.add(v.id);
                incomplete.push({
                    id: v.id,
                    name: v.name || "Unknown",
                    lvnMasked: v.lvnMasked || "••••????",
                    grade: v.grade || "",
                    section: v.section || "",
                    hasVoted,
                    missing
                });
            }
        }

        const duplicates = [];
        let duplicateGroups = 0;
        for (const [, group] of byName.entries()) {
            if (group.length < 2) continue;
            duplicateGroups++;
            for (const v of group) {
                issueIds.add(v.id);
                duplicates.push({
                    id: v.id,
                    name: v.name || "Unknown",
                    lvnMasked: v.lvnMasked || "••••????",
                    grade: v.grade || "—",
                    section: v.section || "—",
                    hasVoted: v.hasVoted,
                    match: `Exact Name (${group.length} records)`
                });
            }
        }

        res.set("Cache-Control", "no-store");
        return res.json({
            success: true,
            checkedAt: new Date().toISOString(),
            summary: {
                recordsChecked: voters.length,
                issuesFound: issueIds.size,
                duplicateGroups,
                duplicateCount: duplicates.length,
                incompleteCount: incomplete.length
            },
            duplicates,
            incomplete
        });
    } catch (e) {
        console.error("[VOTER VALIDATION]", e);
        return res.status(500).json({ error: "Failed to validate voter records." });
    }
});

app.post("/admin/voters/add", async (req, res) => {
    const electionConfig = await getUnifiedElectionConfig(false);
    const regAuth = ElectionMgmt.authorizeRegistrationAction({
        config: electionConfig,
        adminOverride: req.body?.adminOverride === true,
        overrideReason: req.body?.overrideReason || "",
        nowMs: Date.now()
    });
    if (!regAuth.allowed) {
        return res.status(regAuth.status).json({ error: regAuth.error, code: regAuth.code });
    }
    if (regAuth.overridden) {
        await logAdminAction(req, "REGISTRATION_OVERRIDE_BULK_ADD", {
            reason: sanitizeInput(req.body?.overrideReason || "Admin override"),
            electionId: electionConfig.electionId
        });
    }
    const grade = sanitizeInput(req.body.grade || "");
    const section = sanitizeInput(req.body.section || "").toUpperCase();
    const names = Array.isArray(req.body.names) ? req.body.names.map((n) => sanitizeInput(n)) : [];

    if (!grade || isNaN(parseInt(grade))) return res.status(400).json({ error: "Invalid grade value." });
    if (!section) return res.status(400).json({ error: "Section is required." });
    if (names.length === 0) return res.status(400).json({ error: "At least one student name is required." });

    try {
        const targetGrade = String(parseInt(grade));
        const sectionKey = `${targetGrade}_${section}`;
        const [sectionData, gradePrefix] = await Promise.all([
            getOrGenerateCode("section_data", sectionKey),
            getOrGenerateCode("grade_prefix", targetGrade)
        ]);

        const accessCode = sectionData.access_code;
        const sectionPrefix = sectionData.prefix;

        // OPTIMIZATION: Compute bcrypt & AES-GCM ONCE per section instead of 2N times inside the loop!
        const precomputedBcryptCode = await bcrypt.hash(accessCode.toUpperCase(), 10);
        const precomputedEncryptedCode = encryptAccessCode(accessCode);

        // Build lookup map from in-memory VotersStaticCache (0 Firestore reads!)
        const existingByName = new Map();
        for (const v of VotersStaticCache.data) {
            if (v.name) existingByName.set(v.name.toUpperCase().trim(), v);
        }

        const operations = [];
        const newCacheEntries = [];
        let addedCount = 0;
        let updatedCount = 0;

        for (const rawName of names) {
            if (!rawName || !rawName.trim()) continue;
            const cleanName = rawName.toUpperCase().trim();
            const existing = existingByName.get(cleanName);

            if (existing) {
                operations.push({
                    type: "update",
                    ref: db.collection("voters").doc(existing.id),
                    data: {
                        grade: targetGrade,
                        section,
                        code: precomputedBcryptCode,
                        codeHash: precomputedEncryptedCode,
                        updatedAt: admin.firestore.FieldValue.serverTimestamp()
                    }
                });
                existing.grade = targetGrade;
                existing.section = section;
                existing.codeHash = precomputedEncryptedCode;
                updatedCount++;
            } else {
                const randomSuffix = crypto.randomInt(1000000, 9999999).toString();
                const lvn = `${gradePrefix}${sectionPrefix}${randomSuffix}`;
                const hashedLVN = hashLVN(lvn);
                const last4 = lvn.slice(-4);

                // SECURITY FIX: Plaintext `lvn` removed; only AES-256-GCM `lvnEncrypted` is stored
                operations.push({
                    type: "set",
                    ref: db.collection("voters").doc(hashedLVN),
                    data: {
                        lvnEncrypted: encryptLVN(lvn),
                        lvnLast4: last4,
                        name: cleanName,
                        nameKey: cleanName,
                        grade: targetGrade,
                        section,
                        code: precomputedBcryptCode,
                        codeHash: precomputedEncryptedCode,
                        hasVoted: false,
                        addedAt: admin.firestore.FieldValue.serverTimestamp()
                    }
                });

                newCacheEntries.push({
                    id: hashedLVN,
                    lvnMasked: `\u2022\u2022\u2022\u2022${last4}`,
                    lvnLast4: last4,
                    name: cleanName,
                    grade: targetGrade,
                    section,
                    codeHash: precomputedEncryptedCode,
                    addedAt: new Date().toISOString()
                });
                addedCount++;
            }
        }

        // Commit safely in chunks of 400 to never exceed Firestore's 500-op batch limit
        for (let i = 0; i < operations.length; i += 400) {
            const batch = db.batch();
            for (const op of operations.slice(i, i + 400)) {
                if (op.type === "update") batch.update(op.ref, op.data);
                else batch.set(op.ref, op.data);
            }
            await batch.commit();
        }

        // Incrementally update in-memory cache (0 Firestore reads!)
        if (newCacheEntries.length > 0) {
            VotersStaticCache.data.push(...newCacheEntries);
            VotersStaticCache.lastUpdated = new Date().toISOString();
        }

        await logAdminAction(req, "VOTERS_UPSERT", { grade: targetGrade, section, added: addedCount, updated: updatedCount });
        return res.json({
            success: true,
            message: `Processed ${names.length}. Promoted/Updated: ${updatedCount}, New: ${addedCount}`,
            accessCode
        });
    } catch (e) {
        return res.status(500).json({ error: e.message });
    }
});

app.get("/admin/voters/reveal-lvn/:id", revealLvnLimiter, async (req, res) => {
    try {
        const id = sanitizeInput(req.params.id || '');

        // Voter doc IDs are 64-char lowercase hex strings (hashedLVN)
        if (!id || !/^[a-f0-9]{64}$/.test(id)) {
            return res.status(400).json({ error: "Invalid voter ID." });
        }

        const voterRef = db.collection("voters").doc(id);
        const voterSnap = await voterRef.get();

        if (!voterSnap.exists) {
            return res.status(404).json({ error: "Voter not found." });
        }

        const data = voterSnap.data();
        let lvn = null;
        let source = 'unknown';

        // ── Primary path: decrypt from encrypted blob ──
        if (data.lvnEncrypted) {
            lvn = decryptLVN(data.lvnEncrypted);
            if (!lvn) {
                // Decryption failure (bad key or corrupt blob) — never fall through
                console.error(`[REVEAL] Decryption failed for voter ${id}`);
                return res.status(500).json({
                    error: "LVN decryption failed. Check LVN_ENCRYPTION_KEY or contact developer."
                });
            }
            source = 'encrypted';
        }

        // ── Legacy fallback: plaintext lvn field (old docs pre-migration) ──
        if (!lvn && data.lvn) {
            lvn = data.lvn;
            source = 'plaintext_legacy';
        }

        if (!lvn) {
            return res.status(404).json({ error: "LVN not available for this voter." });
        }

        // Audit — log the action but NEVER log the plaintext LVN value itself
        await logAdminAction(req, "ADMIN_REVEAL_LVN", {
            voterId: id,
            voterName: data.name || "Unknown",
            source,
        });

        return res.json({ lvn });

    } catch (e) {
        console.error("[REVEAL LVN] Unexpected error:", e);
        return res.status(500).json({ error: "Failed to reveal LVN." });
    }
});

app.post("/ai/voters/add", requireAIServiceOnly, aiMutationLimiter, async (req, res) => {
    // A key that lives in browser code is public, so this route must not mint credentials while
    // ballots are being cast. (Real fix: move registration behind an admin session.)
    if (liveSystemStatus.isLive === true && process.env.AI_ADD_VOTERS_WHILE_LIVE !== "true") {
        return res.status(409).json({ error: "Voter registration is closed while the election is live." });
    }
    const electionConfig = await getUnifiedElectionConfig(false);
    const regAuth = ElectionMgmt.authorizeRegistrationAction({ config: electionConfig, nowMs: Date.now() });
    if (!regAuth.allowed) {
        return res.status(regAuth.status).json({ error: regAuth.error, code: regAuth.code });
    }
    const grade = sanitizeInput(req.body.grade || '');
    const section = sanitizeInput(req.body.section || '');
    const names = Array.isArray(req.body.names)
        ? req.body.names.map(n => sanitizeInput(n))
        : [];

    if (!grade || isNaN(parseInt(grade))) {
        return res.status(400).json({ error: "Invalid grade value." });
    }

    if (!section.trim()) {
        return res.status(400).json({ error: "Section is required." });
    }

    if (!Array.isArray(names) || names.length === 0) {
        return res.status(400).json({ error: "At least one name is required." });
    }

    if (names.length > 10) {
        return res.status(400).json({ error: "Maximum 10 names per request." });
    }

    try {
        const targetGrade = String(parseInt(grade));
        const upperSection = section.toUpperCase();

        // ==================================================
        // LOW COST DUPLICATE CHECK
        // Stops immediately if one name already exists
        // ==================================================
        for (const rawName of names) {
            if (!rawName || !rawName.trim()) continue;

            const cleanName = rawName.toUpperCase().trim();

            const existSnap = await db.collection("voters")
                .where("nameKey", "==", cleanName)
                .limit(1)
                .get();

            if (!existSnap.empty) {
                return res.json({
                    status: "exist"
                });
            }
        }

        // ==================================================
        // CONTINUE ONLY IF NO DUPLICATES
        // ==================================================
        const sectionKey = `${targetGrade}_${upperSection}`;
        const sectionData = await getOrGenerateCode("section_data", sectionKey);
        const gradePrefix = await getOrGenerateCode("grade_prefix", targetGrade);

        const accessCode = sectionData.access_code;
        const sectionPrefix = sectionData.prefix;

        const batch = db.batch();

        const addedLVNs = [];
        let addedCount = 0;

        for (const rawName of names) {
            if (!rawName || !rawName.trim()) continue;

            const cleanName = rawName.toUpperCase().trim();

            const randomSuffix = crypto.randomInt(1000000, 10000000).toString();

            const lvn = `${gradePrefix}${sectionPrefix}${randomSuffix}`;
            const hashedLVN = hashLVN(lvn);

            const voterRef = db.collection("voters").doc(hashedLVN);

            const encryptedCode = encryptAccessCode(accessCode);
            const bcryptCode = await bcrypt.hash(accessCode.toUpperCase(), 10);

            batch.create(voterRef, {
                lvnEncrypted: encryptLVN(lvn),
                lvnLast4: lvn.slice(-4),
                name: cleanName,
                nameKey: cleanName,
                grade: targetGrade,
                section: upperSection,
                code: bcryptCode,
                codeHash: encryptedCode,
                hasVoted: false,
                addedAt: admin.firestore.FieldValue.serverTimestamp()
            });

            addedLVNs.push(lvn);
            addedCount++;
        }

        await batch.commit();

        invalidateVotersCacheSoon(); // debounced: avoids 10k voter reads per request

        await logSecurityEvent("AI_SERVICE_ADD_VOTERS", req, {
            grade: targetGrade,
            section: upperSection,
            count: addedCount
        });

        return res.json({
            success: true,
            status: "added",
            count: addedCount,
            accessCode: accessCode,
            lvns: addedLVNs
        });

    } catch (error) {
        console.error("AI Service error:", error);

        return res.status(500).json({
            error: "Failed to process voters."
        });
    }
});

app.post("/admin/voters/delete", async (req, res) => {
    try {
        const rawId = sanitizeInput(req.body.id || '');
        const rawLvn = sanitizeInput(req.body.lvn || '');

        let docId;
        if (rawId && /^[a-f0-9]{64}$/.test(rawId)) {
            // Preferred: caller passes the voter doc ID directly (hashedLVN)
            docId = rawId;
        } else if (rawLvn) {
            // Legacy fallback: hash the provided LVN
            docId = hashLVN(rawLvn);
        } else {
            return res.status(400).json({ error: "Voter ID required." });
        }

        const voterRef = db.collection("voters").doc(docId);
        const statusRef = rtdb.ref(`voterStatus/${docId}`);

        const voterSnap = await voterRef.get();
        if (!voterSnap.exists) {
            return res.status(404).json({ error: "Voter not found." });
        }

        const voterData = voterSnap.data() || {};
        const liveSnap = await statusRef.once("value");
        const liveStatus = liveSnap.val() || {};

        const alreadyVoted =
            voterData.hasVoted === true ||
            liveStatus.hasVoted === true;

        if (alreadyVoted) {
            return res.status(409).json({
                error:
                    "Cannot remove a voter that has already voted. " +
                    "If you want to change details proceed on " +
                    "https://currentLinktheUserwason/tools/system/admin/utilities/changeDetails.html"
            });
        }

        await voterRef.delete();
        await statusRef.remove();
        await invalidateVotersCache();

        await logAdminAction(req, "VOTER_DELETE", {
            voterId: docId,
            voterName: voterData.name || "Unknown"
        });

        return res.json({ success: true });

    } catch (e) {
        console.error("Delete voter failed:", e);
        return res.status(500).json({ error: "Delete failed" });
    }
});

const RESET_ERRORS = {
    VOTER_NOT_FOUND: [404, "Voter not found."],
    NO_VERIFIED_BALLOT: [409, "Cannot reset: this voter's ballot could not be identified. Provide the receipt the voter was given. Resetting without revoking would let the old ballot count twice."],
    RECEIPT_MISMATCH: [403, "That receipt does not belong to this voter."],
    LEGACY_RECORD_NEEDS_KEY: [403, "This voter was recorded before ownership proofs existed. A superadmin (or the X-Admin-Key) is required."],
    BALLOT_NOT_FOUND: [404, "No active ballot found for that receipt."],
    ALREADY_REVOKED: [409, "That ballot was already revoked."]
};

app.post("/admin/voters/reset", requireAuth, requireRole("admin"), verifyCSRF, async (req, res) => {
    try {
        const rawId = sanitizeInput(req.body.id || "");
        const rawLvn = sanitizeInput(req.body.lvn || "");
        const providedReceipt = sanitizeInput(req.body.receipt || "").toLowerCase();
        let docId;
        if (rawId && HEX64.test(rawId)) docId = rawId;
        else if (rawLvn) docId = hashLVN(rawLvn);
        else return res.status(400).json({ error: "Voter ID required." });
        if (providedReceipt && !HEX64.test(providedReceipt)) {
            return res.status(400).json({ error: "Invalid receipt format." });
        }

        const keyHeader = req.headers["x-admin-key"];
        const breakGlass = req.user?.role === "superadmin" ||
            (keyHeader && ADMIN_KEY && timingSafeEqualString(String(keyHeader), String(ADMIN_KEY)));

        const voterRef = db.collection("voters").doc(docId);
        const recoveryRef = db.collection("receipt_recovery").doc(docId);
        let revoked = false;

        await db.runTransaction(async (t) => {
            revoked = false;
            const [voterSnap, recoverySnap] = await Promise.all([t.get(voterRef), t.get(recoveryRef)]);
            if (!voterSnap.exists) throw new Error("VOTER_NOT_FOUND");
            const voterData = voterSnap.data() || {};

            if (voterData.hasVoted === true) {
                let targetReceipt = providedReceipt || null;
                if (!targetReceipt && recoverySnap.exists) {
                    const rec = recoverySnap.data();
                    const sealed = (rec.expiresAt?.toMillis?.() || 0) > Date.now() ? openSealedJson(rec.sealed) : null;
                    targetReceipt = sealed?.receipt || null;
                }
                if (!targetReceipt) throw new Error("NO_VERIFIED_BALLOT");

                // Ownership proof: the receipt must match the voter's commitment.
                if (voterData.ballotCommit) {
                    if (!timingSafeEqualString(voterData.ballotCommit, receiptCommitment(docId, targetReceipt))) {
                        throw new Error("RECEIPT_MISMATCH");
                    }
                } else if (!breakGlass) {
                    throw new Error("LEGACY_RECORD_NEEDS_KEY");
                }

                const voteRef = db.collection("votes").doc(targetReceipt);
                // Deterministic ID: a ballot can only ever be revoked once.
                const revokeRef = db.collection("votes").doc(
                    `revoke_${crypto.createHash("sha256").update(targetReceipt).digest("hex")}`
                );
                const [voteSnap, revokeSnap] = await Promise.all([t.get(voteRef), t.get(revokeRef)]);
                if (!voteSnap.exists || voteSnap.data().type === "REVOCATION") throw new Error("BALLOT_NOT_FOUND");
                if (revokeSnap.exists) throw new Error("ALREADY_REVOKED");

                const voteData = voteSnap.data();
                const shardId = voteData.shardId ||
                    `chain_shard_${String(parseInt(docId.slice(0, 4), 16) % SHARD_COUNT).padStart(2, "0")}`;
                const chainRef = db.collection("_meta").doc(shardId);
                const chainSnap = await t.get(chainRef);
                const prevHash = chainSnap.exists ? chainSnap.data().hash : `GENESIS_${shardId}`;
                const prevCount = chainSnap.exists ? (chainSnap.data().count || 0) : 0;
                const sequence = prevCount + 1;
                const revocationHash = crypto.createHash("sha256")
                    .update(`REVOKE:${targetReceipt}:${prevHash}`).digest("hex");

                // Append-only: the ballot itself is never edited or deleted.
                t.set(revokeRef, {
                    type: "REVOCATION", targetReceipt, shardId, hash: revocationHash, prevHash, sequence,
                    createdAt: admin.firestore.FieldValue.serverTimestamp()
                });
                t.set(chainRef, { hash: revocationHash, count: sequence, updatedAt: admin.firestore.FieldValue.serverTimestamp() });
                revoked = true;
            }

            t.update(voterRef, {
                hasVoted: false,
                receipt: admin.firestore.FieldValue.delete(),
                lastBallotId: admin.firestore.FieldValue.delete(),
                ballotCommit: admin.firestore.FieldValue.delete(),
                votedAt: admin.firestore.FieldValue.delete()
            });
            if (recoverySnap.exists) t.delete(recoveryRef);
        });

        await updateVoterStatusInRTDB(docId, { hasVoted: false, isMissed: false, integrityStatus: "PENDING" });
        scheduleAggregateRebuild(); // debounced: one rebuild for many resets, not one full scan each
        await logAdminAction(req, "VOTER_RESET", { voterId: docId, ballotRevoked: revoked });
        return res.json({ success: true, ballotRevoked: revoked });
    } catch (e) {
        const mapped = RESET_ERRORS[e.message];
        if (mapped) return res.status(mapped[0]).json({ error: mapped[1] });
        console.error("Voter reset error:", e);
        return res.status(500).json({ error: "Reset failed." });
    }
});

function isElectionLive() {
    return liveSystemStatus.isLive === true && liveSystemStatus.isMockElection !== true;
}

app.post("/admin/purge", requireAdminKey, async (req, res) => {
    try {
        if (isElectionLive()) {
            return res.status(409).json({ error: "Stop the election before purging data." });
        }
        await logAdminAction(req, "PURGE_ELECTION_DATA", { initiated: true });
        const { json, hash } = await createElectionBackup(db);
        let url = null;
        if (isR2Configured()) {
            const r2Res = await uploadToR2(json, hash, { name: "pre-purge-archive", include: "Everything" });
            url = r2Res.url;
            await db.collection("backup_history").add({
                name: "pre-purge-archive",
                include: "Everything",
                provider: "cloudflare-r2",
                key: r2Res.key,
                hash: r2Res.hash,
                sizeBytes: r2Res.sizeBytes,
                immutable: true,
                retainUntil: r2Res.retainUntil || null,
                createdBy: req.user?.email || "admin",
                createdAt: admin.firestore.FieldValue.serverTimestamp(),
                createdAtMs: Date.now()
            });
        } else {
            url = await uploadToGitHub(json, hash);
        }

        // Verify the backup BEFORE announcing it or deleting anything (the alert used to be created first).
        if (!hash || !url) {
            throw new Error("Backup failed. Purge aborted.");
        }
        await alertManager.createAlert(
            'backup',
            'minor',
            'Archive Created',
            'Election backup saved. Click the archive link below to view all archived election results.',
            { archiveUrl: url },
            24 * 60 * 60 * 1000
        );

        await purgeElectionData();

        // Synchronize in-memory cache so frontend and database match 1:1
        await invalidateVotersCache();
        VerifiedShardCheckpoints.clear();
        GlobalCache.dashboard = {
            isLive: liveSystemStatus?.isLive === true,
            stats: { total: 0, voted: 0, percentage: 0, grades: {} },
            leaderboard: {}
        };
        await refreshLocalResults();

        await alertManager.detectSystemHealth();

        await alertManager.createAlert(
            'election_deleted',
            'major',
            'Election Data Reset',
            'All votes, tallies, and receipts have been purged. Voter roster preserved.',
            {},
            null
        );

        res.json({
            success: true,
            message: "Election data reset and archived successfully.",
            backupHash: hash,
            backupUrl: url
        });

    } catch (e) {
        console.error("PURGE ERROR:", e);
        res.status(500).json({ error: "Purge failed: " + e.message });
    }
});

// Restore is destructive and was reachable with one header. It is now OFF unless explicitly enabled,
// refuses to run during a live election, and needs a typed confirmation bound to the backup hash.
app.post("/admin/restore", requireAdminKey, async (req, res) => {
    try {
        if (process.env.ALLOW_DESTRUCTIVE_RESTORE !== "true") {
            return res.status(403).json({ error: "Restore is disabled. Set ALLOW_DESTRUCTIVE_RESTORE=true for a controlled recovery." });
        }
        if (isElectionLive()) {
            return res.status(409).json({ error: "Cannot restore while the election is live." });
        }
        const { backupUrl, backupHash, confirmation } = req.body;

        if (!backupUrl || !backupHash) {
            return res.status(400).json({ error: "Backup URL and hash required" });
        }
        if (typeof backupHash !== "string" || !HEX64.test(backupHash) ||
            confirmation !== `RESTORE ${backupHash.slice(0, 8)}`) {
            return res.status(400).json({ error: `Type the confirmation: RESTORE ${String(backupHash || "").slice(0, 8)}` });
        }

        // Only OUR backup repository (the old check accepted any repo on GitHub).
        const repo = String(process.env.GITHUB_REPO || "").replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
        const allowed = repo && (
            new RegExp(`^https://raw\\.githubusercontent\\.com/${repo}/`).test(backupUrl) ||
            new RegExp(`^https://api\\.github\\.com/repos/${repo}/`).test(backupUrl)
        );
        if (!allowed) {
            return res.status(400).json({ error: "Untrusted backup URL" });
        }

        const response = await axios.get(backupUrl, {
            responseType: 'text',
            timeout: 60000,
            headers: {
                Authorization: `Bearer ${process.env.GITHUB_TOKEN}`,
                Accept: "application/vnd.github.raw"
            }
        });

        await logAdminAction(req, "RESTORE_ELECTION", { initiated: true });
        const result = await restoreElectionFromBackup(response.data, backupHash);

        await alertManager.detectSystemHealth();

        res.json({
            success: true,
            restored: result
        });

    } catch (e) {
        console.error("RESTORE ERROR:", e);
        res.status(500).json({ error: e.message });
    }
});

app.post("/admin/retally", async (req, res) => {
    try {
        const dashboard = await rebuildAggregates();
        await alertManager.clearResolvedAlerts("vote_integrity");
        await logAdminAction(req, "RETALLY_VOTES", { totalVoted: dashboard.stats.voted });
        return res.json({
            success: true,
            message: `Re-tally complete. Verified Votes: ${dashboard.stats.voted}.`
        });
    } catch (e) {
        return res.status(500).json({ error: "Re-tally failed." });
    }
});

app.get("/admin/candidates", async (req, res) => {
    try {
        const raw = await fetchRawCandidatesFromSource();
        if (!GlobalCache.candidates || Object.keys(GlobalCache.candidates).length === 0) {
            await refreshLocalCandidates();
        }
        const pubMap = GlobalCache.candidates || {};
        const pubIdSet = new Set();
        Object.values(pubMap).forEach(opts => {
            (opts || []).forEach(c => {
                if (c && c.id) pubIdSet.add(String(c.id));
            });
        });

        const published = [];
        const unpublished = [];
        Object.entries(raw || {}).forEach(([position, options]) => {
            (options || []).forEach(c => {
                const isPub = !!(c && c.id && pubIdSet.has(String(c.id)));
                const item = {
                    id: c.id || "",
                    position,
                    name: c.name || "",
                    party: c.party || "Independent",
                    organization: c.organization || "",
                    img: c.img || "none",
                    hash: c.hash || (c.id ? hashCandidateId(c.id) : ""),
                    isPublished: isPub
                };
                if (isPub) published.push(item);
                else unpublished.push(item);
            });
        });

        return res.json({ success: true, published, unpublished });
    } catch (e) {
        return res.status(500).json({ error: "Failed to load admin candidates." });
    }
});

app.post("/admin/publish/candidates", async (req, res) => {
    try {
        if (liveSystemStatus.isLive === true && req.body?.allowWhileLive !== true) {
            return res.status(409).json({ error: "Candidates are locked while the election is live. Send allowWhileLive:true to override." });
        }
        const freshData = await fetchRawCandidatesFromSource();
        if (freshData) {
            await db.collection("app_config").doc("candidates_static").set({
                payload: freshData,
                lastUpdated: admin.firestore.FieldValue.serverTimestamp()
            });
            // Rebuilds candidates AND candidateHashMap (the map used to go stale, so new candidates failed validation).
            if (!(await refreshLocalCandidates())) throw new Error("Candidate cache refresh failed.");
            await logAdminAction(req, "PUBLISH_CANDIDATES", { success: true, allowWhileLive: liveSystemStatus.isLive === true });
            await alertManager.createAlert(
                'candidate_sync',
                'minor',
                'Candidates Published',
                'Candidates successfully synced.',
                {},
                10 * 60 * 1000
            );


            await alertManager.detectSystemHealth();
            await alertManager.clearResolvedAlerts("candidate_sync");
            return res.json({ success: true, message: "Candidates published successfully." });
        } else {
            throw new Error("No data returned from source collections.");
        }
    } catch (e) {
        res.status(500).json({ error: "Update Failed: " + e.message });
    }
});

app.post("/admin/publish/results", async (req, res) => {
    try {
        const success = await refreshLocalResults();
        if (!success) {
            return res.status(500).json({ error: "Update Failed: could not refresh results." });
        }
        const payload = removeUndefined({
            ...(GlobalCache.dashboard || {}),
            lastUpdated: new Date().toISOString()
        });
        await db.collection("app_config").doc("results_public").set(payload);
        await logAdminAction(req, "PUBLISH_RESULTS", { ok: true });
        return res.json({ success: true });
    } catch (e) {
        console.error("[PUBLISH RESULTS]", e);
        return res.status(500).json({ error: "Publish results failed: " + (e.message || "Unknown error") });
    }
});

app.get("/admin/status", (req, res) => {
    res.json(GlobalCache.timestamps);
});

app.post("/admin/add-party", async (req, res) => {
    const rawCandidates = req.body.candidates || [];
    const fallbackOrg = sanitizeInput(req.body.organization || '');
    const candidates = rawCandidates.map(c => ({
        position: sanitizeInput(c.position || ''),
        id: sanitizeInput(c.id || ''),
        name: sanitizeInput(c.name || ''),
        party: sanitizeInput(c.party || ''),
        organization: sanitizeInput(c.organization || fallbackOrg || ''),
        img: c.img || "none"
    }));
    try {
        await db.runTransaction(async (t) => {
            const allRefs = ALL_POSITIONS.map(pos => db.collection("candidates").doc(pos));
            const allSnaps = await t.getAll(...allRefs);
            const globalNames = new Set();
            const partyCounts = {};
            const idByPosition = {};
            ALL_POSITIONS.forEach(pos => {
                partyCounts[pos] = {};
                idByPosition[pos] = new Set();
            });
            allSnaps.forEach((snap, idx) => {
                const posId = ALL_POSITIONS[idx];
                if (!snap.exists) return;
                const list = snap.data().options || [];
                list.forEach(c => {
                    const orgKey = c && c.organization ? String(c.organization).toUpperCase().trim() : "";
                    const name = c && c.name ? String(c.name).toUpperCase().trim() : "";
                    const party = c && c.party ? String(c.party).toUpperCase().trim() : "";
                    const id = c && c.id ? String(c.id) : "";
                    if (name) globalNames.add(orgKey + "::" + name);
                    if (party) {
                        const pk = orgKey + "::" + party;
                        partyCounts[posId][pk] = (partyCounts[posId][pk] || 0) + 1;
                    }
                    if (id) idByPosition[posId].add(id);
                });
            });
            const groupedData = {};
            for (const c of candidates) {
                if (!c || !c.position || !c.id || !c.name) continue;
                const pos = String(c.position).trim();
                const idStr = String(c.id).trim();
                const orgStr = String(c.organization || "").trim();
                const orgKey = orgStr.toUpperCase();
                const nameUpper = String(c.name).toUpperCase().trim();
                const partyUpper = String(c.party || "").toUpperCase().trim();
                if (!ALL_POSITIONS.includes(pos)) throw new Error(`Invalid position '${pos}'.`);
                if (!partyUpper) throw new Error(`Missing party name for ${pos}.`);
                if (idByPosition[pos].has(idStr)) throw new Error(`Candidate ID '${idStr}' already exists for ${pos}.`);
                if (globalNames.has(orgKey + "::" + nameUpper)) throw new Error(`ERROR: '${c.name}' is already a candidate${orgStr ? ' in ' + orgStr : ''}.`);
                const limitPerParty = MULTI_POSITIONS.includes(pos) ? 2 : 1;
                const pk = orgKey + "::" + partyUpper;
                const currentCount = partyCounts[pos][pk] || 0;
                if (currentCount >= limitPerParty) throw new Error(`Party '${c.party}' already has ${limitPerParty} candidate(s) for ${pos}${orgStr ? ' in ' + orgStr : ''}.`);
                globalNames.add(orgKey + "::" + nameUpper);
                partyCounts[pos][pk] = currentCount + 1;
                idByPosition[pos].add(idStr);
                if (!groupedData[pos]) groupedData[pos] = [];
                groupedData[pos].push({
                    id: idStr,
                    name: nameUpper,
                    party: partyUpper,
                    organization: orgStr,
                    img: c.img || "none",
                });
            }
            const positionsToUpdate = Object.keys(groupedData);
            positionsToUpdate.forEach(pos => {
                const newCands = groupedData[pos];
                const ref = db.collection("candidates").doc(pos);
                t.set(ref, { options: admin.firestore.FieldValue.arrayUnion(...newCands) }, { merge: true });
            });
        });
        await refreshLocalCandidates();
        await logAdminAction(req, "ADD_PARTY", { success: true });
        await createAlert(
            "candidate_sync",
            "minor",
            "📢 Candidate Update Needed",
            "New candidates added but not published.",
            {},
            24 * 60 * 60 * 1000
        );
        return res.json({ success: true });

    } catch (e) {
        if (res.headersSent) return;
        res.status(400).json({ error: e.message });
    }
});

app.post("/admin/delete", async (req, res) => {
    const position = sanitizeInput(req.body.position || '');
    const candidateId = sanitizeInput(req.body.candidateId || '');
    const partyName = sanitizeInput(req.body.partyName || '');
    try {
        if (partyName) {
            const normParty = partyName.toUpperCase();
            const batch = db.batch();
            const refs = ALL_POSITIONS.map(pos => db.collection("candidates").doc(pos));
            const snaps = await db.getAll(...refs);
            snaps.forEach((s, i) => {
                if (!s.exists) return;
                const opts = s.data().options || [];
                const newOpts = opts.filter(c => String(c.party).toUpperCase() !== normParty);
                if (newOpts.length !== opts.length) batch.update(refs[i], { options: newOpts });
            });
            await batch.commit();
            await refreshLocalCandidates();
            await logAdminAction(req, "DELETE_PARTY", { partyName });

            return res.json({ success: true });
        }
        if (position && candidateId) {
            const docRef = db.collection("candidates").doc(position);
            await db.runTransaction(async t => {
                const s = await t.get(docRef);
                if (!s.exists) throw new Error("No doc");
                const opts = s.data().options || [];
                const newOpts = opts.filter(c => String(c.id) !== String(candidateId));
                t.update(docRef, { options: newOpts });
            });
            await refreshLocalCandidates();
            await logAdminAction(req, "DELETE_CANDIDATE", { position, candidateId });
            return res.json({ success: true });
        }

        await alertManager.detectSystemHealth();
        res.status(400).json({ error: "Bad Params" });
    } catch (e) {
        res.status(500).json({ error: e.message });
    }
});

app.post("/admin/election/reset", requireAdminKey, async (req, res) => {
    const confirmation = sanitizeInput(req.body.confirmation || '');
    if (confirmation !== "DELETE ELECTION DATA") return res.status(403).json({ error: "Security Mismatch." });
    if (isElectionLive()) return res.status(409).json({ error: "Stop the election before resetting election data." });
    try {
        await db.collection("immutable_audit").add({
            event: "ELECTION_RESET",
            adminEmail: req.user?.email || "unknown",
            ip: req.ip,
            timestamp: admin.firestore.FieldValue.serverTimestamp()
        });

        // 1. Un-vote every voter (sequential batches: no unbounded concurrency).
        const votersSnapshot = await db.collection("voters").where("hasVoted", "==", true).get();
        for (let i = 0; i < votersSnapshot.docs.length; i += 400) {
            const batch = db.batch();
            votersSnapshot.docs.slice(i, i + 400).forEach((doc) => batch.update(doc.ref, {
                hasVoted: false,
                votedAt: admin.firestore.FieldValue.delete(),
                receipt: admin.firestore.FieldValue.delete(),
                lastBallotId: admin.firestore.FieldValue.delete(),
                ballotCommit: admin.firestore.FieldValue.delete()
            }));
            await batch.commit();
        }

        // 2. Delete ballots AND everything that continued the old chain. Without clearing the shard
        //    heads the next ballot chained to a deleted record and verification failed forever.
        for (const name of ["votes", "results", "_meta", "used_nonces", "receipt_recovery", "qr_recoveries", "qr_credentials", "qr_cred_by_voter"]) {
            await deleteCollectionInBatches(db.collection(name), 500);
        }
        await rtdb.ref("voterStatus").remove().catch(() => {});
        await rtdb.ref("activeSessions").remove().catch(() => {});
        VerifiedShardCheckpoints.clear();
        lastIntegrityResult = null;

        GlobalCache.dashboard = GlobalCache.dashboard || {};
        GlobalCache.dashboard.stats = { total: 0, voted: 0, percentage: 0, grades: {} };
        GlobalCache.dashboard.leaderboard = {};
        await invalidateVotersCache();
        await refreshLocalResults();
        await logAdminAction(req, "ELECTION_RESET", { success: true });
        res.json({ success: true, message: "Election system successfully reset." });
    } catch (e) {
        console.error("Election reset error:", e);
        res.status(500).json({ error: "Reset failed partially. Check logs." });
    }
});

app.get("/admin/election/state", async (req, res) => {
    try {
        const [unified, institutionProfile, activeSessionCount] = await Promise.all([
            getUnifiedElectionConfig(true),
            getInstitutionProfile(false),
            getActiveSessionCountAndPrune()
        ]);
        const nowMs = Date.now();
        const lifecycle = ElectionMgmt.deriveElectionLifecycle(unified, nowMs);
        return res.json({
            success: true,
            serverTimeMs: nowMs,
            activeSessionCount,
            config: unified,
            lifecycle,
            institutionProfile
        });
    } catch (e) {
        return res.status(500).json({ error: "Failed to load election state." });
    }
});

app.get("/admin/settings/institution", async (req, res) => {
    try {
        const force = req.query?.refresh === "1";
        const data = await getInstitutionProfile(force);
        return res.json({ success: true, cached: !force, ...data });
    } catch (e) {
        return res.status(500).json({ error: "Failed to load institution settings." });
    }
});

app.post("/admin/settings/institution", async (req, res) => {
    try {
        const saved = await saveInstitutionProfile(req.body || {}, req);
        return res.json({ success: true, ...saved });
    } catch (e) {
        if (e.code === "VALIDATION_ERROR") {
            return res.status(400).json({ error: e.message });
        }
        return res.status(500).json({ error: "Failed to save institution settings." });
    }
});

app.get("/admin/election/audit", async (req, res) => {
    try {
        const snap = await db.collection("admin_audit")
            .orderBy("createdAt", "desc")
            .limit(30)
            .get();
        const logs = snap.docs.map((doc) => {
            const d = doc.data() || {};
            return {
                id: doc.id,
                action: d.action || "UNKNOWN",
                adminEmail: d.adminEmail || "system",
                electionId: d.electionId || null,
                reason: d.reason || null,
                createdAt: d.createdAt?.toDate ? d.createdAt.toDate().toISOString() : null
            };
        });
        return res.json({ success: true, logs });
    } catch (e) {
        return res.status(500).json({ error: "Failed to load election audit logs." });
    }
});

app.post("/admin/settings/session", gateMockElectionToggle, async (req, res) => {
    try {
        const {
            voterTime,
            votingTimeLimitMinutes,
            activeGrade,
            gradeSessions,
            isLive,
            isPaused,
            isQueue,
            isMockElection,
            expectedConfigVersion,
            reason
        } = req.body || {};

        const resolvedTimeLimit = votingTimeLimitMinutes !== undefined
            ? votingTimeLimitMinutes
            : (voterTime !== undefined && voterTime !== "" ? Number(voterTime) : undefined);

        const activeSessionCount = await getActiveSessionCountAndPrune();
        const result = await updateUnifiedElectionConfig({
            expectedVersion: expectedConfigVersion,
            req,
            auditAction: "SET_ELECTION_OPERATIONAL_STATE",
            reason,
            mutator: (current) => {
                const check = ElectionMgmt.validateOperationalUpdate(current, {
                    isLive,
                    isPaused,
                    isQueue,
                    isMockElection,
                    activeGrade,
                    gradeSessions,
                    votingTimeLimitMinutes: resolvedTimeLimit
                }, { activeSessionCount, nowMs: Date.now() });

                if (!check.ok) {
                    const err = new Error(Object.values(check.errors)[0]);
                    err.code = "VALIDATION_ERROR";
                    err.errors = check.errors;
                    throw err;
                }
                return { operational: check.nextOperational };
            }
        });

        return res.json({
            success: true,
            configVersion: result.config.configVersion,
            operational: result.config.operational,
            lifecycle: result.lifecycle,
            isLive: result.config.operational.isLive,
            isPaused: result.config.operational.isPaused,
            isQueue: result.config.operational.isQueue,
            isMockElection: result.config.operational.isMockElection,
            activeGrade: result.config.operational.activeGrade,
            gradeSessions: result.config.operational.gradeSessions,
            votingTimeLimitMinutes: result.config.operational.votingTimeLimitMinutes
        });
    } catch (e) {
        if (e.code === "STALE_CONFIG") {
            return res.status(409).json({ error: e.message, code: e.code, currentVersion: e.currentVersion });
        }
        if (e.code === "VALIDATION_ERROR") {
            return res.status(400).json({ error: e.message, errors: e.errors });
        }
        return res.status(500).json({ error: "Failed to update election status." });
    }
});

app.post("/admin/settings/schedule", async (req, res) => {
    try {
        const { registration, voting, expectedConfigVersion, reason } = req.body || {};
        const result = await updateUnifiedElectionConfig({
            expectedVersion: expectedConfigVersion,
            req,
            auditAction: "UPDATE_ELECTION_SCHEDULE",
            reason,
            mutator: (current) => {
                const check = ElectionMgmt.validateScheduleUpdate(current, { registration, voting }, Date.now());
                if (!check.ok) {
                    const err = new Error(Object.values(check.errors)[0]);
                    err.code = "VALIDATION_ERROR";
                    err.errors = check.errors;
                    throw err;
                }
                return { schedule: check.nextSchedule };
            }
        });

        return res.json({
            success: true,
            configVersion: result.config.configVersion,
            schedule: result.config.schedule,
            lifecycle: result.lifecycle
        });
    } catch (e) {
        if (e.code === "STALE_CONFIG") {
            return res.status(409).json({ error: e.message, code: e.code, currentVersion: e.currentVersion });
        }
        if (e.code === "VALIDATION_ERROR") {
            return res.status(400).json({ error: e.message, errors: e.errors });
        }
        return res.status(500).json({ error: "Failed to update election schedule." });
    }
});

app.post("/admin/whitelist-tokens", requireAuth, requireRole("admin"), async (req, res) => {
    try {
        let representativeName = sanitizeInput(req.body.representativeName || '');
        let representativeFirstName = getRepresentativeFirstName(representativeName);
        const gradeLevel = sanitizeInput(String(req.body.gradeLevel || ''));
        const useFor = sanitizeInput(req.body.useFor || '');
        const badgeType = sanitizeInput(req.body.badgeType || '');
        const applyToOtherPcDevicesOnSameIp = req.body.applyToOtherPcDevicesOnSameIp === true;
        const sharedPcDeviceLimitRaw = Number(req.body.sharedPcDeviceLimit);
        const expiresAtRaw = req.body.expiresAt;
        const isFacultyDeviceToken = isFacultyGradeLevel(gradeLevel);

        const allowedGrades = new Set(["7", "8", "9", "10", "11", "12", FACULTY_GRADE_LEVEL]);
        const allowedBadgeTypes = new Set([BADGE_TRUSTED_STUDENT_DEVICE, BADGE_FACILITY_VOTING_DEVICE]);
        const allowedUseFor = new Set([WHITELIST_USE_EXTRA_DEVICES, WHITELIST_USE_PC_VOTING_SESSION]);

        if (!representativeName && !isFacultyDeviceToken) {
            return res.status(400).json({ error: "Representative name is required." });
        }

        if (!allowedGrades.has(gradeLevel)) {
            return res.status(400).json({ error: "A valid grade level from G7 to G12 or Faculty is required." });
        }

        if (!allowedUseFor.has(useFor)) {
            return res.status(400).json({ error: "A valid whitelist privilege is required." });
        }

        if (!allowedBadgeTypes.has(badgeType)) {
            return res.status(400).json({ error: "A valid badge type is required." });
        }

        if (useFor === WHITELIST_USE_PC_VOTING_SESSION && badgeType !== BADGE_FACILITY_VOTING_DEVICE) {
            return res.status(400).json({
                error: "PC Voting Session privilege is only allowed for Facility Voting Device tokens."
            });
        }

        if (applyToOtherPcDevicesOnSameIp && (
            useFor !== WHITELIST_USE_PC_VOTING_SESSION ||
            badgeType !== BADGE_FACILITY_VOTING_DEVICE
        )) {
            return res.status(400).json({
                error: "Shared school Wi-Fi/IP access is only allowed for Facility Voting Device PC Voting Session tokens."
            });
        }

        const requestedPrivilegeExpiresAt = new Date(expiresAtRaw);
        if (Number.isNaN(requestedPrivilegeExpiresAt.getTime())) {
            return res.status(400).json({ error: "A valid privilege expiration time is required." });
        }

        const now = new Date();
        const maxExpiry = new Date(now.getTime() + (5 * 60 * 60 * 1000));
        const tokenExpiresAt = new Date(now.getTime() + WHITELIST_TOKEN_ACTIVATION_TTL_MS);
        const hasExtendedPcSessionExpiry =
            useFor === WHITELIST_USE_PC_VOTING_SESSION &&
            badgeType === BADGE_FACILITY_VOTING_DEVICE;

        if (requestedPrivilegeExpiresAt <= now) {
            return res.status(400).json({ error: "Privilege expiration must be in the future." });
        }

        if (!hasExtendedPcSessionExpiry && requestedPrivilegeExpiresAt > maxExpiry) {
            return res.status(400).json({ error: "Privilege expiration cannot exceed a 5-hour validity window." });
        }

        if (!hasExtendedPcSessionExpiry && getManilaDateKey(requestedPrivilegeExpiresAt) !== getManilaDateKey(now)) {
            return res.status(400).json({ error: "Privilege expiration must remain within the current calendar day." });
        }

        const privilegeDurationMs = requestedPrivilegeExpiresAt.getTime() - now.getTime();

        const [strictSettings, activeDevices, usableTokensSnap] = await Promise.all([
            getStrictProtocolSettings(true),
            getActiveWhitelistedDevices(true),
            db.collection("whitelist_tokens")
                .where("revoked", "==", false)
                .get()
        ]);

        const sharedPcDeviceLimit = applyToOtherPcDevicesOnSameIp
            ? Math.floor(sharedPcDeviceLimitRaw)
            : 1;

        if (applyToOtherPcDevicesOnSameIp && (
            !Number.isInteger(sharedPcDeviceLimit) ||
            sharedPcDeviceLimit < 2 ||
            sharedPcDeviceLimit > strictSettings.maxDevices
        )) {
            return res.status(400).json({
                error: `Shared PC device limit must be a whole number from 2 to ${strictSettings.maxDevices}.`
            });
        }

        const reservedPendingDeviceSlots = usableTokensSnap.docs.reduce((count, doc) => {
            const tokenData = doc.data() || {};
            const tokenExpiresAt = tokenData.expiresAt?.toDate ? tokenData.expiresAt.toDate() : new Date(tokenData.expiresAt || 0);
            const withinWindow = tokenExpiresAt instanceof Date && !Number.isNaN(tokenExpiresAt.getTime()) && tokenExpiresAt > now;
            const belowLimit = Number(tokenData.activationCount || 0) < Number(tokenData.activationLimit || 1);
            if (!withinWindow || !belowLimit) return count;
            return count + getSharedPcDeviceLimit(tokenData);
        }, 0);

        if ((activeDevices.length + reservedPendingDeviceSlots + sharedPcDeviceLimit) > strictSettings.maxDevices) {
            return res.status(400).json({
                error: `Whitelist limit reached. Maximum assisted-device capacity is ${strictSettings.maxDevices}.`
            });
        }

        const facultyDeviceNumberPreview = isFacultyDeviceToken
            ? getNextFacultyDeviceNumberFromActiveDevices(activeDevices)
            : null;
        if (isFacultyDeviceToken) {
            representativeName = buildFacultyDeviceName(facultyDeviceNumberPreview);
            representativeFirstName = "e-boto";
        }

        const rawToken = buildWhitelistToken();
        const tokenHash = hashWhitelistToken(rawToken);
        const tokenPreview = `${rawToken.slice(0, 4)}...${rawToken.slice(-4)}`;

        await db.collection("whitelist_tokens").doc(tokenHash).set({
            tokenHash,
            tokenPreview,
            representativeName,
            representativeFirstName,
            gradeLevel,
            facultyDeviceToken: isFacultyDeviceToken,
            facultyDeviceNumberPreview,
            useFor,
            badgeType,
            status: "active",
            revoked: false,
            queueBypass: true,
            queueBypassOnly: true,
            pcVotingSession: useFor === WHITELIST_USE_PC_VOTING_SESSION,
            applyToOtherPcDevicesOnSameIp,
            sharedPcDeviceLimit,
            privilegeDurationMs,
            requestedPrivilegeExpiresAt: admin.firestore.Timestamp.fromDate(requestedPrivilegeExpiresAt),
            activationLimit: 1,
            activationCount: 0,
            assignedRepresentative: {
                name: representativeName,
                firstName: representativeFirstName,
                gradeLevel,
                facultyDeviceNumberPreview
            },
            policy: {
                validDuringElectionHours: true,
                expiresAutomatically: true,
                singleActivationOnly: true,
                queueBypassOnly: true,
                pcVotingSession: useFor === WHITELIST_USE_PC_VOTING_SESSION,
                applyToOtherPcDevicesOnSameIp,
                limitedToVotingPcDevices: applyToOtherPcDevicesOnSameIp,
                requiresSameSchoolIp: applyToOtherPcDevicesOnSameIp,
                maxAuthorizedPcDevices: sharedPcDeviceLimit,
                extendedExpiryAllowed: hasExtendedPcSessionExpiry
            },
            createdBy: req.user?.uid || "admin",
            createdAt: admin.firestore.FieldValue.serverTimestamp(),
            activatedAt: null,
            lastUsedAt: null,
            expiresAt: admin.firestore.Timestamp.fromDate(tokenExpiresAt)
        });

        await logAdminAction(req, "CREATE_WHITELIST_TOKEN", {
            tokenPreview,
            representativeName,
            representativeFirstName,
            gradeLevel,
            facultyDeviceToken: isFacultyDeviceToken,
            facultyDeviceNumberPreview,
            useFor,
            badgeType,
            applyToOtherPcDevicesOnSameIp,
            sharedPcDeviceLimit,
            activationLimit: 1,
            tokenExpiresAt: tokenExpiresAt.toISOString(),
            requestedPrivilegeExpiresAt: requestedPrivilegeExpiresAt.toISOString(),
            privilegeDurationMs
        });

        invalidateStrictProtocolsCache();

        res.json({
            success: true,
            token: rawToken,
            tokenPreview,
            representativeName,
            representativeFirstName,
            gradeLevel,
            facultyDeviceToken: isFacultyDeviceToken,
            facultyDeviceNumberPreview,
            useFor,
            badgeType,
            applyToOtherPcDevicesOnSameIp,
            sharedPcDeviceLimit,
            expiresAt: tokenExpiresAt.toISOString(),
            tokenExpiresAt: tokenExpiresAt.toISOString(),
            requestedPrivilegeExpiresAt: requestedPrivilegeExpiresAt.toISOString(),
            privilegeDurationMs,
            activationLimit: 1
        });

    } catch (e) {
        console.error("[WHITELIST TOKEN CREATE]", e);
        res.status(500).json({ error: "Failed to create whitelist token." });
    }
});

app.get("/admin/whitelist-devices", requireAuth, requireRole("admin"), async (req, res) => {
    try {
        const [strictSettings, devices, pendingTokens] = await Promise.all([
            getStrictProtocolSettings(false),
            getActiveWhitelistedDevices(false),
            getPendingWhitelistTokens(false)
        ]);

        const entries = [
            ...pendingTokens.map((token) => ({
                type: "token",
                id: token.id,
                representativeName: token.representativeName,
                representativeFirstName: token.representativeFirstName,
                gradeLevel: token.gradeLevel,
                facultyDeviceNumber: token.facultyDeviceNumber || null,
                deviceName: isFacultyGradeLevel(token.gradeLevel)
                    ? token.representativeName
                    : `${token.representativeFirstName} Device`,
                tokenPreview: token.tokenPreview,
                deviceIp: "Awaiting activation",
                badgeType: token.badgeType,
                useFor: token.useFor,
                applyToOtherPcDevicesOnSameIp: token.applyToOtherPcDevicesOnSameIp === true,
                sharedPcDeviceLimit: token.sharedPcDeviceLimit || null,
                expiresAt: token.expiresAt,
                status: "Pending Activation"
            })),
            ...devices.map((device) => ({
                type: "device",
                id: device.id,
                representativeName: device.representativeName,
                representativeGradeLevel: device.representativeGradeLevel,
                gradeLevel: device.representativeGradeLevel,
                facultyDeviceNumber: device.facultyDeviceNumber || null,
                deviceName: device.deviceName,
                tokenPreview: device.tokenPreview,
                deviceIp: device.deviceIp,
                badgeType: device.badgeType,
                useFor: device.useFor,
                applyToOtherPcDevicesOnSameIp: device.applyToOtherPcDevicesOnSameIp === true,
                sharedPcDeviceLimit: device.sharedPcDeviceLimit || null,
                pcVotingDevice: device.pcVotingDevice === true,
                source: device.source || "whitelist_token",
                expiresAt: device.expiresAt,
                status: "Active"
            }))
        ].sort((a, b) => new Date(a.expiresAt) - new Date(b.expiresAt));

        const activeFacultyDeviceCount = devices.filter((device) =>
            isFacultyGradeLevel(device.representativeGradeLevel) ||
            /^e-boto Faculty Device\s+\d+/i.test(String(device.representativeName || device.deviceName || ""))
        ).length;
        const nextFacultyDeviceNumber = getNextFacultyDeviceNumberFromActiveDevices(devices);

        res.json({
            success: true,
            maxDevices: strictSettings.maxDevices,
            activeCount: devices.length,
            activeFacultyDeviceCount,
            nextFacultyDeviceNumber,
            entries
        });
    } catch (e) {
        console.error("[WHITELIST DEVICES]", e);
        res.status(500).json({ error: "Failed to load whitelisted devices." });
    }
});

app.post("/admin/whitelist/revoke", requireAuth, requireRole("admin"), async (req, res) => {
    try {
        const kind = sanitizeInput(req.body.kind || '');
        const id = sanitizeInput(req.body.id || '');

        if (!kind || !id || !["token", "device"].includes(kind)) {
            return res.status(400).json({ error: "A valid whitelist record is required." });
        }

        if (kind === "token") {
            const tokenRef = db.collection("whitelist_tokens").doc(id);
            const tokenSnap = await tokenRef.get();
            if (!tokenSnap.exists) {
                return res.status(404).json({ error: "Whitelist token not found." });
            }

            await tokenRef.set({
                revoked: true,
                status: "revoked",
                revokedAt: admin.firestore.FieldValue.serverTimestamp(),
                revokedBy: req.user?.uid || "admin"
            }, { merge: true });

            await logAdminAction(req, "REVOKE_WHITELIST_TOKEN", { tokenHash: id });
        } else {
            const deviceRef = db.collection("activated_devices").doc(id);
            const deviceSnap = await deviceRef.get();
            if (!deviceSnap.exists) {
                return res.status(404).json({ error: "Activated device not found." });
            }

            const deviceData = deviceSnap.data() || {};
            const revokedAt = admin.firestore.FieldValue.serverTimestamp();
            const revokedBy = req.user?.uid || "admin";
            const revokeUpdate = {
                revoked: true,
                revokedAt,
                revokedBy
            };
            const isSharedPcSessionDevice =
                !!deviceData.tokenHash &&
                deviceData.applyToOtherPcDevicesOnSameIp === true &&
                isPcVotingSessionRecord(deviceData);

            if (isSharedPcSessionDevice) {
                const batch = db.batch();
                batch.set(deviceRef, revokeUpdate, { merge: true });
                batch.set(db.collection("whitelist_tokens").doc(deviceData.tokenHash), {
                    sharedPcActivatedDeviceFingerprints: admin.firestore.FieldValue.arrayRemove(id),
                    sharedPcLastRevokedAt: revokedAt,
                    sharedPcLastRevokedDeviceId: id,
                    revokedBy
                }, { merge: true });
                await batch.commit();
            } else if (deviceData.tokenHash) {
                const relatedDevicesSnap = await db.collection("activated_devices")
                    .where("tokenHash", "==", deviceData.tokenHash)
                    .get();
                const batch = db.batch();
                relatedDevicesSnap.forEach((doc) => {
                    const relatedData = doc.data() || {};
                    if (relatedData.revoked !== true) {
                        batch.set(doc.ref, revokeUpdate, { merge: true });
                    }
                });
                batch.set(deviceRef, revokeUpdate, { merge: true });
                await batch.commit();
            } else {
                await deviceRef.set(revokeUpdate, { merge: true });
            }

            if (deviceData.tokenHash && !isSharedPcSessionDevice) {
                await db.collection("whitelist_tokens").doc(deviceData.tokenHash).set({
                    revoked: true,
                    status: "revoked",
                    revokedAt,
                    revokedBy
                }, { merge: true });
            }

            await logAdminAction(req, "REVOKE_WHITELIST_DEVICE", {
                deviceId: id,
                tokenHash: deviceData.tokenHash || null,
                sharedPcSessionDeviceOnly: isSharedPcSessionDevice
            });
        }

        invalidateStrictProtocolsCache();
        res.json({ success: true });
    } catch (e) {
        console.error("[WHITELIST REVOKE]", e);
        res.status(500).json({ error: "Failed to revoke whitelist entry." });
    }
});

app.post("/admin/strict-protocols/settings", requireAuth, requireRole("admin"), async (req, res) => {
    try {
        const maxDevicesRaw = Number(req.body.maxDevices);
        if (!Number.isFinite(maxDevicesRaw) || maxDevicesRaw < 1 || maxDevicesRaw > STRICT_PROTOCOLS_MAX_LIMIT) {
            return res.status(400).json({ error: `Maximum devices must be between 1 and ${STRICT_PROTOCOLS_MAX_LIMIT}.` });
        }

        const maxDevices = Math.floor(maxDevicesRaw);

        await db.collection("settings").doc("strictProtocols").set({
            maxDevices,
            updatedAt: admin.firestore.FieldValue.serverTimestamp(),
            updatedBy: req.user?.uid || "admin"
        }, { merge: true });

        invalidateStrictProtocolsCache();
        await logAdminAction(req, "UPDATE_STRICT_PROTOCOLS", { maxDevices });

        res.json({
            success: true,
            maxDevices
        });
    } catch (e) {
        console.error("[STRICT PROTOCOLS SETTINGS]", e);
        res.status(500).json({ error: "Failed to update strict protocol settings." });
    }
});

app.post("/activate/:token", async (req, res) => {
    let failureCode = 500;

    try {
        const rawToken = String(req.params.token || '').trim();
        if (!rawToken) {
            failureCode = 404;
            throw new Error("Token not found.");
        }

        const tokenHash = hashWhitelistToken(rawToken);
        const tokenRef = db.collection("whitelist_tokens").doc(tokenHash);
        const deviceFingerprint = getAssistedDeviceFingerprint(req);
        const deviceRef = db.collection("activated_devices").doc(deviceFingerprint);
        const deviceIp = getClientIp(req);

        let responsePayload = null;

        await db.runTransaction(async (tx) => {
            const [tokenSnap, deviceSnap] = await Promise.all([
                tx.get(tokenRef),
                tx.get(deviceRef)
            ]);

            if (!tokenSnap.exists) {
                failureCode = 404;
                throw new Error("Token not found.");
            }

            const tokenData = tokenSnap.data() || {};
            const tokenExpiresAt = tokenData.expiresAt?.toDate ? tokenData.expiresAt.toDate() : new Date(tokenData.expiresAt);
            const now = new Date();
            const tokenIsPcVotingSession =
                tokenData.badgeType === BADGE_FACILITY_VOTING_DEVICE &&
                tokenData.useFor === WHITELIST_USE_PC_VOTING_SESSION;
            const tokenGradeLevel = tokenData.gradeLevel || "";
            const tokenIsFacultyDevice = isFacultyGradeLevel(tokenGradeLevel);

            const existingDevice = deviceSnap.exists ? (deviceSnap.data() || {}) : null;
            const existingExpiry = existingDevice?.expiresAt?.toDate ? existingDevice.expiresAt.toDate() : new Date(existingDevice?.expiresAt || 0);
            const fallbackDeviceName = `${getRepresentativeFirstName(tokenData.representativeFirstName || tokenData.representativeName)} Device`;
            const isExistingDeviceActive =
                existingDevice &&
                existingDevice.revoked !== true &&
                existingExpiry instanceof Date &&
                !Number.isNaN(existingExpiry.getTime()) &&
                existingExpiry > now;
            const isExistingActivationValid =
                isExistingDeviceActive &&
                existingDevice.tokenHash === tokenHash;

            if (tokenIsPcVotingSession && (!isLikelyPcDeviceRequest(req) || !getVotingPcDeviceId(req))) {
                failureCode = 403;
                throw new Error("PC Voting Session tokens can only be activated from a recognized PC voting device.");
            }

            if (isExistingActivationValid) {
                if (tokenIsPcVotingSession && normalizeClientIp(existingDevice.deviceIp || "") !== deviceIp) {
                    failureCode = 403;
                    throw new Error("This PC Voting Session token is restricted to the school Wi-Fi/IP address where it was activated.");
                }

                responsePayload = {
                    activated: true,
                    alreadyActive: true,
                    queueBypass: existingDevice.queueBypass === true,
                    tokenPreview: tokenData.tokenPreview,
                    representativeName: existingDevice.representativeName || tokenData.representativeName,
                    gradeLevel: existingDevice.representativeGradeLevel || tokenData.gradeLevel,
                    facultyDeviceNumber: extractFacultyDeviceNumber(existingDevice),
                    badgeType: tokenData.badgeType || BADGE_TRUSTED_STUDENT_DEVICE,
                    useFor: tokenData.useFor || WHITELIST_USE_EXTRA_DEVICES,
                    applyToOtherPcDevicesOnSameIp: tokenData.applyToOtherPcDevicesOnSameIp === true,
                    sharedPcDeviceLimit: tokenData.applyToOtherPcDevicesOnSameIp === true ? getSharedPcDeviceLimit(tokenData) : null,
                    activatedAt: existingDevice.activatedAt?.toDate ? existingDevice.activatedAt.toDate().toISOString() : null,
                    expiresAt: existingExpiry.toISOString(),
                    deviceFingerprintPreview: `${deviceFingerprint.slice(0, 6)}...${deviceFingerprint.slice(-6)}`,
                    deviceIp: existingDevice.deviceIp || deviceIp,
                    deviceName: existingDevice.deviceName || fallbackDeviceName
                };
                return;
            }

            if (isExistingDeviceActive) {
                failureCode = 403;
                throw new Error("This device already has an active activation token. Wait until the current privilege expires or revoke it from Strict Protocols before activating another token.");
            }

            if (!(tokenExpiresAt instanceof Date) || Number.isNaN(tokenExpiresAt.getTime())) {
                failureCode = 410;
                throw new Error("Token is no longer valid.");
            }

            if (tokenData.revoked === true) {
                failureCode = 403;
                throw new Error("This activation token has been revoked.");
            }

            if (tokenExpiresAt <= now) {
                failureCode = 410;
                throw new Error("This activation token has expired because it was not activated within 2 hours.");
            }

            const activationLimit = Number(tokenData.activationLimit || 1);
            const activationCount = Number(tokenData.activationCount || 0);
            const privilegeDurationMs = Number(tokenData.privilegeDurationMs || 0);
            if (!Number.isFinite(privilegeDurationMs) || privilegeDurationMs <= 0) {
                failureCode = 410;
                throw new Error("Token is no longer valid.");
            }
            const deviceExpiresAt = new Date(now.getTime() + privilegeDurationMs);

            if (activationCount >= activationLimit) {
                failureCode = 403;
                throw new Error("This activation token has already reached its activation limit.");
            }

            let activatedRepresentativeName = tokenData.representativeName || "Unknown Representative";
            let activatedRepresentativeFirstName = tokenData.representativeFirstName || getRepresentativeFirstName(activatedRepresentativeName);
            let deviceName = tokenIsFacultyDevice ? activatedRepresentativeName : fallbackDeviceName;
            let facultyDeviceNumber = tokenIsFacultyDevice ? extractFacultyDeviceNumber(tokenData) : null;

            if (tokenIsFacultyDevice) {
                const facultyIdentity = await buildFacultyDeviceIdentityForTransaction(tx, now);
                activatedRepresentativeName = facultyIdentity.representativeName;
                activatedRepresentativeFirstName = facultyIdentity.representativeFirstName;
                deviceName = facultyIdentity.deviceName;
                facultyDeviceNumber = facultyIdentity.facultyDeviceNumber;
            }

            tx.set(deviceRef, {
                deviceFingerprint,
                deviceName,
                deviceIp,
                representativeName: activatedRepresentativeName,
                representativeGradeLevel: tokenGradeLevel,
                facultyDeviceNumber,
                tokenHash,
                tokenPreview: tokenData.tokenPreview,
                badgeType: tokenData.badgeType || BADGE_TRUSTED_STUDENT_DEVICE,
                useFor: tokenData.useFor || WHITELIST_USE_EXTRA_DEVICES,
                applyToOtherPcDevicesOnSameIp: tokenData.applyToOtherPcDevicesOnSameIp === true,
                sharedPcDeviceLimit: tokenData.applyToOtherPcDevicesOnSameIp === true ? getSharedPcDeviceLimit(tokenData) : null,
                pcVotingDevice: tokenIsPcVotingSession,
                clientSurface: tokenIsPcVotingSession ? "activate" : "activation",
                sharedIpScope: tokenIsPcVotingSession && tokenData.applyToOtherPcDevicesOnSameIp === true ? deviceIp : null,
                queueBypass: true,
                revoked: false,
                activatedAt: admin.firestore.FieldValue.serverTimestamp(),
                lastValidatedAt: admin.firestore.FieldValue.serverTimestamp(),
                expiresAt: admin.firestore.Timestamp.fromDate(deviceExpiresAt),
                source: "whitelist_token"
            }, { merge: true });

            const nextActivationCount = activationCount + 1;
            const tokenUpdate = {
                activationCount: nextActivationCount,
                activatedAt: admin.firestore.FieldValue.serverTimestamp(),
                lastUsedAt: admin.firestore.FieldValue.serverTimestamp(),
                status: nextActivationCount >= activationLimit ? "consumed" : "active"
            };

            if (tokenData.applyToOtherPcDevicesOnSameIp === true) {
                tokenUpdate.sharedPcDeviceLimit = getSharedPcDeviceLimit(tokenData);
                tokenUpdate.sharedPcActivatedDeviceFingerprints = admin.firestore.FieldValue.arrayUnion(deviceFingerprint);
            }

            if (tokenIsFacultyDevice) {
                tokenUpdate.representativeName = activatedRepresentativeName;
                tokenUpdate.representativeFirstName = activatedRepresentativeFirstName;
                tokenUpdate.facultyDeviceNumberPreview = facultyDeviceNumber;
                tokenUpdate.activatedFacultyDeviceNumber = facultyDeviceNumber;
            }

            tx.update(tokenRef, tokenUpdate);

            responsePayload = {
                activated: true,
                alreadyActive: false,
                queueBypass: true,
                tokenPreview: tokenData.tokenPreview,
                representativeName: activatedRepresentativeName,
                gradeLevel: tokenGradeLevel,
                facultyDeviceNumber,
                badgeType: tokenData.badgeType || BADGE_TRUSTED_STUDENT_DEVICE,
                useFor: tokenData.useFor || WHITELIST_USE_EXTRA_DEVICES,
                applyToOtherPcDevicesOnSameIp: tokenData.applyToOtherPcDevicesOnSameIp === true,
                sharedPcDeviceLimit: tokenData.applyToOtherPcDevicesOnSameIp === true ? getSharedPcDeviceLimit(tokenData) : null,
                activatedAt: now.toISOString(),
                expiresAt: deviceExpiresAt.toISOString(),
                deviceFingerprintPreview: `${deviceFingerprint.slice(0, 6)}...${deviceFingerprint.slice(-6)}`,
                deviceIp,
                deviceName
            };
        });

        strictProtocolsCache.devices = Array.isArray(strictProtocolsCache.devices)
            ? [
                ...strictProtocolsCache.devices.filter(device => device.id !== deviceFingerprint),
                {
                    id: deviceFingerprint,
                    deviceName: responsePayload.deviceName,
                    representativeName: responsePayload.representativeName,
                    representativeGradeLevel: responsePayload.gradeLevel,
                    facultyDeviceNumber: responsePayload.facultyDeviceNumber || null,
                    tokenPreview: responsePayload.tokenPreview,
                    deviceIp: responsePayload.deviceIp,
                    badgeType: responsePayload.badgeType,
                    useFor: responsePayload.useFor,
                    applyToOtherPcDevicesOnSameIp: responsePayload.applyToOtherPcDevicesOnSameIp === true,
                    sharedPcDeviceLimit: responsePayload.sharedPcDeviceLimit || null,
                    pcVotingDevice: responsePayload.useFor === WHITELIST_USE_PC_VOTING_SESSION,
                    queueBypass: responsePayload.queueBypass,
                    activatedAt: responsePayload.activatedAt,
                    expiresAt: responsePayload.expiresAt
                }
            ].sort((a, b) => new Date(a.expiresAt) - new Date(b.expiresAt))
            : null;
        strictProtocolsCache.tokens = Array.isArray(strictProtocolsCache.tokens)
            ? strictProtocolsCache.tokens.filter(token => token.tokenHash !== tokenHash)
            : null;
        strictProtocolsCache.loadedAt = Date.now();

        return res.json({
            success: true,
            ...responsePayload
        });

    } catch (e) {
        const status = failureCode || 500;
        return res.status(status).json({ error: e.message || "Activation failed." });
    }
});

app.post("/admin/session/end", async (req, res) => {
    try {
        const settingsSnap = await db.collection("settings").doc("electionStatus").get();
        const activeGrade = settingsSnap.exists ? settingsSnap.data().activeGrade : "ALL";
        let query = db.collection("voters").where("hasVoted", "==", false);
        if (activeGrade && activeGrade !== "ALL" && activeGrade !== 0) {
            query = query.where("grade", "==", String(activeGrade));
        }
        const snapshot = await query.get();
        const BATCH_LIMIT = 400;
        let currentBatch = db.batch();
        let count = 0;
        const commits = [];

        const rtdbMissed = {};
        snapshot.forEach(doc => {
            if (!doc.data().isMissed) {
                rtdbMissed[`${doc.id}/isMissed`] = true;
                currentBatch.update(doc.ref, {
                    isMissed: true,
                    missedAt: admin.firestore.FieldValue.serverTimestamp()
                });
                count++;
                if (count % BATCH_LIMIT === 0) {
                    commits.push(currentBatch.commit());
                    currentBatch = db.batch();
                }
            }
        });

        if (count % BATCH_LIMIT !== 0) commits.push(currentBatch.commit());
        await Promise.all(commits);
        // The admin list reads voterStatus (RTDB): without this "MISSED" never displayed.
        if (Object.keys(rtdbMissed).length > 0) {
            await rtdb.ref("voterStatus").update(rtdbMissed).catch(e => console.error("[SESSION END] RTDB sync failed:", e.message));
        }

        await logAdminAction(req, "SESSION_END", { count });
        res.json({ success: true, count });
    } catch (e) {
        res.status(500).json({ error: e.message });
    }
});

app.post("/admin/voters/reset-missed", async (req, res) => {
    try {
        const lvn = sanitizeInput(req.body.lvn || '');
        if (!lvn) return res.status(400).json({ error: "LVN required" });
        const hashedLVN = hashLVN(lvn);
        await db.collection("voters").doc(hashedLVN).update({
            isMissed: false,
            missedAt: admin.firestore.FieldValue.delete()
        });
        await logAdminAction(req, "RESET_MISSED", { lvn: "***" });
        res.json({ success: true });
    } catch (e) {
        res.status(500).json({ error: "Reset failed" });
    }
});

app.get("/admin/forms/submissions", async (req, res) => {
    try {
        const now = new Date();
        const currentYear = now.getFullYear();
        const startYear = now.getMonth() < 5 ? currentYear - 1 : currentYear;
        const sy = `${startYear}-${startYear + 1}`;
        const snapshot = await db.collection("forms").doc(sy)
            .collection("submissions")
            .orderBy("submittedAt", "desc")
            .limit(50)
            .get();
        const submissions = [];
        let lastUpdated = null;
        snapshot.forEach(doc => {
            const data = doc.data();
            const submittedAt = data.submittedAt ? data.submittedAt.toDate().toISOString() : null;
            if (!lastUpdated) lastUpdated = submittedAt;
            submissions.push({
                id: doc.id,
                grade: data.grade,
                section: data.section,
                count: data.names ? data.names.length : 0,
                submittedAt: submittedAt,
                encoder: data.encoder
            });
        });
        res.json({ sy: sy, lastUpdated: lastUpdated, submissions: submissions });
    } catch (e) {
        res.status(500).json({ error: "Failed to load submissions." });
    }
});

app.get("/api/admin/report-data", requireAuth, requireRole("admin"), async (req, res) => {
    try {
        // Zero Firestore reads: the aggregate already counts registered voters and ACTIVE ballots.
        let stats = GlobalCache.dashboard?.stats;
        if (!stats || !Number.isFinite(Number(stats.total))) {
            await ensureSystemReady();
            stats = GlobalCache.dashboard?.stats || { total: 0, voted: 0, grades: {} };
        }
        const totalRegistered = Number(stats.total) || 0;
        const totalVotes = Number(stats.voted) || 0;
        const turnoutRate = totalRegistered === 0 ? 0 : (totalVotes / totalRegistered) * 100;

        const gradeStats = {};
        for (const [g, s] of Object.entries(stats.grades || {})) {
            const total = Number(s.total) || 0;
            const voted = Number(s.voted) || 0;
            gradeStats[g] = { total, voted, turnout: total === 0 ? 0 : (voted / total) * 100 };
        }

        const systemHealth = await alertManager.detectSystemHealth();

        res.json({
            REG_USR: totalRegistered,
            VT_CST: totalVotes,
            TN_RT: turnoutRate.toFixed(2) + "%",
            RG_VT: totalRegistered - totalVotes,
            CURRENTDATEANDTIME: new Date().toLocaleString(),
            gradeStats,
            systemHealth
        });

    } catch (e) {
        console.error(e);
        res.status(500).json({ error: "Failed to generate report data" });
    }
});

app.get("/api/system/health", async (req, res) => {
    try {
        // Anonymous callers (uptime monitors / Render) get a cheap liveness answer: no reads, no writes.
        if (!(await isAdminRequest(req))) {
            return res.json({ status: "ok", time: new Date().toISOString() });
        }
        const health = await alertManager.detectSystemHealth();
        return res.json(health);
    } catch (e) {
        return res.status(500).json({ error: "Health check failed" });
    }
});

// ============================================================================
// 30s BACKGROUND PROBE (Firebase, Cloudflare, Render, Process)
// ============================================================================
let _lastCpuUsage = process.cpuUsage();
let _lastCpuTimeMs = Date.now();
let _lastProviderStatusAt = 0;

async function fetchStatusPageSummary(url, target) {
    try {
        const res = await axios.get(url, { timeout: 5000 });
        if (res.data && res.data.status) {
            target.indicator = res.data.status.indicator || "none";
            target.description = res.data.status.description || "Operational";
            target.updatedAt = Date.now();
        }
    } catch (_) {
        // Keep last known status if external status page is unreachable
    }
}

async function runTelemetryProbe() {
    const now = Date.now();

    // 1. Node Process CPU % & Memory %
    const cpuDelta = process.cpuUsage(_lastCpuUsage);
    const elapsedMs = Math.max(1, now - _lastCpuTimeMs);
    _lastCpuUsage = process.cpuUsage();
    _lastCpuTimeMs = now;
    const cpuPercent = Math.min(100, Math.round((((cpuDelta.user + cpuDelta.system) / 1000) / elapsedMs) * 1000) / 10);
    const memPercent = Math.min(100, Math.round((process.memoryUsage().rss / MEMORY_LIMIT_BYTES) * 1000) / 10);
    EBTelemetry.push("cpu", cpuPercent);
    EBTelemetry.push("mem", memPercent);

    // 2. Roll up HTTP API latency (median) & 5xx error %
    const b = EBTelemetry.httpBucket;
    if (b.latencies.length > 0) {
        const sorted = [...b.latencies].sort((x, y) => x - y);
        const median = Math.round(sorted[Math.floor(sorted.length / 2)]);
        EBTelemetry.push("api", median);
    }
    if (b.total > 0) {
        const errPct = Math.round((b.errors5xx / b.total) * 1000) / 10;
        EBTelemetry.push("fail", errPct);
    }
    EBTelemetry.httpBucket = { latencies: [], total: 0, errors5xx: 0 };

    // 3. Firebase Firestore read latency & RTDB write probe
    const fsStart = Date.now();
    try {
        await db.collection("settings").doc("config").get();
        const fsMs = Date.now() - fsStart;
        EBTelemetry.push("dbl", fsMs);
        EBTelemetry.push("dbr", true);
        EBTelemetry.push("fb", EBTelemetry.rtdbConnected !== false);
        if (fsMs > 400) EBTelemetry.slowdownTimestamps.push(now);
    } catch (_) {
        EBTelemetry.push("dbr", false);
        EBTelemetry.push("fb", false);
        EBTelemetry.connIncidents24h.push(now);
    }

    // Lightweight RTDB write probe once per 60s so dbw is verified even before votes arrive
    if (!EBTelemetry._lastDbwProbeAt || now - EBTelemetry._lastDbwProbeAt >= 60_000) {
        EBTelemetry._lastDbwProbeAt = now;
        try {
            await rtdb.ref("_health/probe").set({ ts: now });
            EBTelemetry.push("dbw", true);
        } catch (_) {
            EBTelemetry.push("dbw", false);
            EBTelemetry.connIncidents24h.push(now);
        }
    }

    // 3b. Firebase Auth check (listUsers(1) every 60s) & RTDB active-connection usage % (dbu)
    if (!EBTelemetry._lastAuthProbeAt || now - EBTelemetry._lastAuthProbeAt >= 60_000) {
        EBTelemetry._lastAuthProbeAt = now;
        try {
            await admin.auth().listUsers(1);
            EBTelemetry.push("auth", true);
        } catch (_) {
            EBTelemetry.push("auth", false);
        }
    }

    try {
        const activeConns = await getActiveSessionCount();
        const maxConns = Number(process.env.RTDB_MAX_CONNECTIONS) || 100;
        const usagePct = Math.min(100, Math.round((activeConns / maxConns) * 1000) / 10);
        EBTelemetry.push("dbu", usagePct);
    } catch (_) {}

    // 3c. Queue longest-wait estimate when queue is enabled
    if (liveSystemStatus?.isQueue === true) {
        try {
            const qSnap = await rtdb.ref("queue").once("value");
            const qData = qSnap.val() || {};
            let maxWaitMin = 0;
            for (const gVal of Object.values(qData)) {
                const lastPos = Number(gVal?.lastPosition || 0);
                const servingUpTo = Number(gVal?.servingUpTo || QUEUE_MAX_ACTIVE);
                const waiting = Math.max(0, lastPos - servingUpTo);
                if (waiting > 0) {
                    const est = Math.ceil(waiting / QUEUE_MAX_ACTIVE) * 5;
                    if (est > maxWaitMin) maxWaitMin = est;
                }
            }
            EBTelemetry.push("queue", maxWaitMin);
        } catch (_) {}
    }

    // Prune 1h and 24h rolling windows
    const oneHourAgo = now - 3600_000;
    const oneDayAgo = now - 86400_000;
    EBTelemetry.slowRequestTimestamps = EBTelemetry.slowRequestTimestamps.filter(t => t >= oneHourAgo);
    EBTelemetry.slowdownTimestamps = EBTelemetry.slowdownTimestamps.filter(t => t >= oneHourAgo);
    EBTelemetry.connIncidents24h = EBTelemetry.connIncidents24h.filter(t => t >= oneDayAgo);
    EBTelemetry.requestLog1h = EBTelemetry.requestLog1h.filter(r => r.ts >= oneHourAgo);

    // 4. Voter & Admin Frontend Availability (uses GET + /vote.html fallback if root returns 404)
    const baseOrigin = (process.env.VOTER_SITE_URL || allowedOrigins[0] || "").trim().replace(/\/$/, "");
    const voterUrl = process.env.VOTER_SITE_URL ? process.env.VOTER_SITE_URL.trim() : baseOrigin;
    const adminUrl = (process.env.ADMIN_SITE_URL || (baseOrigin ? `${baseOrigin}/admin.html` : "")).trim();
    async function probeUrl(url, fallbackUrl) {
        if (!url) return null;
        try {
            const r = await axios.get(url, { timeout: 5000, maxRedirects: 5, validateStatus: s => s < 400 });
            if (r.status < 400) return true;
        } catch (_) {}
        if (fallbackUrl && fallbackUrl !== url) {
            try {
                const r2 = await axios.get(fallbackUrl, { timeout: 5000, maxRedirects: 5, validateStatus: s => s < 400 });
                if (r2.status < 400) return true;
            } catch (_) {}
        }
        return false;
    }
    if (voterUrl) {
        const [vOk, aOk] = await Promise.all([
            probeUrl(voterUrl, baseOrigin ? `${baseOrigin}/vote.html` : null),
            adminUrl ? probeUrl(adminUrl, null) : Promise.resolve(true)
        ]);
        EBTelemetry.app.voter = vOk;
        EBTelemetry.app.admin = aOk;
        EBTelemetry.push("app", Boolean(vOk && aOk));
    }

    // 5. Render & Cloudflare Public Status (cached 60s)
    if (now - _lastProviderStatusAt >= 60_000) {
        _lastProviderStatusAt = now;
        await Promise.all([
            fetchStatusPageSummary("https://status.render.com/api/v2/status.json", EBTelemetry.providers.render),
            fetchStatusPageSummary("https://www.cloudflarestatus.com/api/v2/status.json", EBTelemetry.providers.cloudflare)
        ]);
    }

    const renderOk = !["major", "critical"].includes(EBTelemetry.providers.render.indicator);
    EBTelemetry.push("server", renderOk);
}

setTimeout(() => { runTelemetryProbe().catch(() => {}); }, 4000);
setInterval(() => { runTelemetryProbe().catch(() => {}); }, 30_000).unref();

function ageInMinutes(ts) {
    if (!ts) return null;
    return Math.round(((Date.now() - ts) / 60000) * 10) / 10;
}

app.get("/api/admin/system-health/readings", requireAuth, requireRole("admin"), (req, res) => {
    const queueOn = liveSystemStatus?.isQueue === true;
    res.set("Cache-Control", "no-store");
    res.json({
        app:    { s: EBTelemetry.app.s,    age: ageInMinutes(EBTelemetry.app.updatedAt),    voter: EBTelemetry.app.voter, admin: EBTelemetry.app.admin },
        server: { s: EBTelemetry.server.s, age: ageInMinutes(EBTelemetry.server.updatedAt) },
        fb:     { s: EBTelemetry.fb.s,     age: ageInMinutes(EBTelemetry.fb.updatedAt) },
        auth:   { s: EBTelemetry.auth.s,   age: ageInMinutes(EBTelemetry.auth.updatedAt) },
        dbr:    { s: EBTelemetry.dbr.s,    age: ageInMinutes(EBTelemetry.dbr.updatedAt) },
        dbw:    { s: EBTelemetry.dbw.s,    age: ageInMinutes(EBTelemetry.dbw.updatedAt) },
        dbl:    { s: EBTelemetry.dbl.s,    age: ageInMinutes(EBTelemetry.dbl.updatedAt) },
        dbu:    { s: EBTelemetry.dbu.s,    age: ageInMinutes(EBTelemetry.dbu.updatedAt) },
        api:    { s: EBTelemetry.api.s,    age: ageInMinutes(EBTelemetry.api.updatedAt) },
        fail:   { s: EBTelemetry.fail.s,   age: ageInMinutes(EBTelemetry.fail.updatedAt) },
        cpu:    { s: EBTelemetry.cpu.s,    age: ageInMinutes(EBTelemetry.cpu.updatedAt) },
        mem:    { s: EBTelemetry.mem.s,    age: ageInMinutes(EBTelemetry.mem.updatedAt) },
        queue:  { on: queueOn, s: EBTelemetry.queue.s, age: ageInMinutes(EBTelemetry.queue.updatedAt) },
        vote:   {
            live: isElectionLive(),
            submitted: EBTelemetry.vote.submitted,
            confirmed: EBTelemetry.vote.confirmed,
            stuck: EBTelemetry.vote.stuck,
            age: ageInMinutes(EBTelemetry.vote.updatedAt)
        },
        perf: {
            slowRequestsLastHour: EBTelemetry.slowRequestTimestamps.length,
            slowdownsLastHour: EBTelemetry.slowdownTimestamps.length,
            uptimeSec: Math.round(process.uptime())
        },
        conn: {
            rtdbConnected: EBTelemetry.rtdbConnected,
            incidentsLast24h: EBTelemetry.connIncidents24h.length
        },
        providers: EBTelemetry.providers
    });
});

app.get("/api/admin/diagnostics", requireAuth, requireRole("admin"), async (req, res) => {
    try {
        const oneHourAgo = Date.now() - 3600_000;
        const recent = EBTelemetry.requestLog1h.filter(r => r.ts >= oneHourAgo);
        const total = recent.length;
        const okCount = recent.filter(r => r.status < 500).length;
        const successRatePct = total > 0 ? Math.round((okCount / total) * 1000) / 10 : null;
        const avgReplyMs = total > 0 ? Math.round(recent.reduce((s, r) => s + r.ms, 0) / total) : null;

        const byRoute = new Map();
        for (const r of recent) {
            let entry = byRoute.get(r.route);
            if (!entry) { entry = { route: r.route, totalMs: 0, count: 0 }; byRoute.set(r.route, entry); }
            entry.totalMs += r.ms;
            entry.count++;
        }
        const slowest = Array.from(byRoute.values())
            .map(e => ({ route: e.route, avgMs: Math.round(e.totalMs / e.count), count: e.count }))
            .sort((a, b) => b.avgMs - a.avgMs)
            .slice(0, 6);

        const [activeAlerts, alertLogs] = await Promise.all([
            alertManager.getActiveAlerts().catch(() => []),
            alertManager.getAlertLogs(30).catch(() => [])
        ]);

        const normalizeTs = (t) => t?.toDate ? t.toDate().toISOString() : (t?._seconds ? new Date(t._seconds * 1000).toISOString() : null);
        const notifications = [
            ...activeAlerts.map(a => ({
                id: a.id,
                time: normalizeTs(a.createdAt),
                title: a.title || a.type || "Alert",
                message: a.message || "",
                level: a.level || "minor",
                status: a.acknowledged ? "Acknowledged" : "Active",
                active: true
            })),
            ...alertLogs.map(l => ({
                id: l.originalAlertId || l.id,
                time: normalizeTs(l.loggedAt || l.createdAt),
                title: l.title || l.type || "Alert",
                message: l.message || "",
                level: l.level || "minor",
                status: "Dismissed",
                active: false
            }))
        ];

        res.set("Cache-Control", "no-store");
        res.json({
            api: { successRatePct, avgReplyMs, requestsLastHour: total, slowest },
            failed: EBTelemetry.failedRequests,
            notifications
        });
    } catch (e) {
        console.error("[DIAGNOSTICS]", e);
        res.status(500).json({ error: "Failed to load diagnostics" });
    }
});

// ============================================================================
// THIRD-PARTY DATABASE HEALTH: CLOUD MONITORING & CLOUD BILLING API TELEMETRY
// ============================================================================
let _gcpAccessTokenCache = { token: null, expiresAt: 0 };
let _fxRateCache = { rate: 64.17, updatedAt: 0 };
let _firebaseUsageCache = { data: null, updatedAt: 0 };

async function getGcpAccessToken() {
    const now = Date.now();
    if (_gcpAccessTokenCache.token && now < _gcpAccessTokenCache.expiresAt - 60_000) {
        return _gcpAccessTokenCache.token;
    }
    const clientEmail = process.env.FIREBASE_CLIENT_EMAIL;
    const rawKey = process.env.FIREBASE_PRIVATE_KEY;
    if (!clientEmail || !rawKey) throw new Error("Missing Firebase service account credentials");

    const iat = Math.floor(now / 1000);
    const exp = iat + 3600;
    const header = Buffer.from(JSON.stringify({ alg: "RS256", typ: "JWT" })).toString("base64url");
    const claim = Buffer.from(JSON.stringify({
        iss: clientEmail,
        scope: "https://www.googleapis.com/auth/monitoring.read https://www.googleapis.com/auth/cloud-billing.readonly",
        aud: "https://oauth2.googleapis.com/token",
        iat,
        exp
    })).toString("base64url");

    const sign = crypto.createSign("RSA-SHA256");
    sign.update(`${header}.${claim}`);
    const signature = sign.sign(rawKey.replace(/\\n/g, "\n"), "base64url");
    const assertion = `${header}.${claim}.${signature}`;

    const tokenRes = await axios.post(
        "https://oauth2.googleapis.com/token",
        new URLSearchParams({
            grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer",
            assertion
        }),
        { timeout: 10000 }
    );
    _gcpAccessTokenCache = {
        token: tokenRes.data.access_token,
        expiresAt: now + (Number(tokenRes.data.expires_in || 3600) * 1000)
    };
    return _gcpAccessTokenCache.token;
}

async function getUsdToPhpRate() {
    const now = Date.now();
    if (_fxRateCache.updatedAt && now - _fxRateCache.updatedAt < 6 * 3600_000) {
        return _fxRateCache.rate;
    }
    try {
        const res = await axios.get("https://open.er-api.com/v6/latest/USD", { timeout: 5000 });
        const php = Number(res.data?.rates?.PHP);
        if (Number.isFinite(php) && php > 20 && php < 200) {
            _fxRateCache = { rate: Number(php.toFixed(2)), updatedAt: now };
        }
    } catch (_) {}
    return _fxRateCache.rate;
}

async function queryCloudMonitoring(projectId, token, metricType, { startTime, endTime, aligner = "ALIGN_SUM", mode = "sum" }) {
    const url = `https://monitoring.googleapis.com/v3/projects/${encodeURIComponent(projectId)}/timeSeries`;
    const params = {
        filter: `metric.type="${metricType}"`,
        "interval.startTime": startTime,
        "interval.endTime": endTime,
        "aggregation.alignmentPeriod": "86400s",
        "aggregation.perSeriesAligner": aligner
    };
    const res = await axios.get(url, {
        params,
        headers: { Authorization: `Bearer ${token}` },
        timeout: 10000
    });
    const series = Array.isArray(res.data?.timeSeries) ? res.data.timeSeries : [];
    if (series.length === 0) return 0;

    let total = 0;
    let count = 0;
    let latest = 0;
    let latestTs = 0;

    for (const ts of series) {
        for (const pt of (ts.points || [])) {
            const v = pt.value || {};
            const num = Number(v.doubleValue ?? v.int64Value ?? v.distributionValue?.mean ?? 0);
            if (!Number.isFinite(num)) continue;
            total += num;
            count++;
            const ptTs = new Date(pt.interval?.endTime || 0).getTime();
            if (ptTs >= latestTs) {
                latestTs = ptTs;
                latest = num;
            }
        }
    }
    if (mode === "latest") return latest;
    if (mode === "mean") return count > 0 ? total / count : 0;
    return total;
}

app.get("/api/admin/firebase-usage", requireAuth, requireRole("admin"), async (req, res) => {
    try {
        const forceRefresh = req.query?.refresh === "1";
        const nowMs = Date.now();
        if (forceRefresh) {
            _gcpAccessTokenCache = { token: null, expiresAt: 0 };
        }
        if (!forceRefresh && _firebaseUsageCache.data && (nowMs - _firebaseUsageCache.updatedAt) < 60_000) {
            res.set("Cache-Control", "no-store");
            return res.json(_firebaseUsageCache.data);
        }

        const projectId = process.env.FIREBASE_PROJECT_ID;
        const now = new Date();
        const monthStart = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), 1, 0, 0, 0)).toISOString();
        const dayStart = new Date(nowMs - 24 * 3600_000).toISOString();
        const endTime = now.toISOString();

        const [fxRate, activeConns] = await Promise.all([
            getUsdToPhpRate(),
            getActiveSessionCount().catch(() => 0)
        ]);

        const fallbackLatency = EBTelemetry.dbl?.s?.length
            ? EBTelemetry.dbl.s[EBTelemetry.dbl.s.length - 1]
            : 0;

        const metrics = {
            rtdb_store: 0, rtdb_dl: 0, rtdb_conn: activeConns, rtdb_rules: 0,
            fs_store: 0, fs_reads: 0, fs_writes: 0, fs_deletes: 0, fs_load: 0, fs_rules: 0,
            fn_inv: 0, fn_gbs: 0, fn_egress: 0, fn_load: fallbackLatency, fn_rules: 0,
            st_store: 0, st_dl: 0, st_ops: 0, st_rules: 0
        };

        let source = "Live Firebase Admin Telemetry (Spark Plan)";
        let plan = "Spark";
        let billingEnabled = false;
        const warnings = [];
        const GB = 1024 * 1024 * 1024;

        async function populateSparkFallback() {
            const [rtdbSnap, votersCnt, votesCnt, candsCnt, auditCnt] = await Promise.all([
                rtdb.ref("/").once("value").catch(() => null),
                db.collection("voters").count().get().catch(() => null),
                db.collection("votes").count().get().catch(() => null),
                db.collection("candidates").count().get().catch(() => null),
                db.collection("admin_audit").count().get().catch(() => null)
            ]);

            if (rtdbSnap) {
                const rtdbBytes = Buffer.byteLength(JSON.stringify(rtdbSnap.val() || {}), "utf8");
                metrics.rtdb_store = Number((rtdbBytes / GB).toFixed(5));
                const hourlyReqs = EBTelemetry.requestLog1h.length;
                metrics.rtdb_dl = Number((((rtdbBytes * Math.max(1, activeConns + hourlyReqs)) / GB)).toFixed(4));
            }
            metrics.rtdb_conn = activeConns;
            metrics.rtdb_rules = EBTelemetry.requestLog1h.length + (EBTelemetry.vote?.submitted || 0);

            const totalDocs =
                (votersCnt?.data()?.count || 0) +
                (votesCnt?.data()?.count || 0) +
                (candsCnt?.data()?.count || 0) +
                (auditCnt?.data()?.count || 0);
            metrics.fs_store = Number(((totalDocs * 1024) / GB).toFixed(5));
            metrics.fs_reads = Math.max(totalDocs, EBTelemetry.requestLog1h.length * 3);
            metrics.fs_writes = (votesCnt?.data()?.count || 0) + (auditCnt?.data()?.count || 0);
            metrics.fs_load = Math.round((EBTelemetry.requestLog1h.length / 3600) * 10) / 10;
            metrics.fs_rules = metrics.fs_reads;

            metrics.fn_inv = EBTelemetry.requestLog1h.length;
            metrics.fn_load = fallbackLatency || (EBTelemetry.api?.s?.length ? EBTelemetry.api.s[EBTelemetry.api.s.length - 1] : 0);
            metrics.fn_gbs = Math.round(metrics.fn_inv * ((metrics.fn_load || 120) / 1000) * 0.25);
            metrics.fn_rules = metrics.fn_inv;

            try {
                if (typeof admin.storage === "function") {
                    const bucket = admin.storage().bucket(`${projectId}.appspot.com`);
                    const [files] = await bucket.getFiles({ maxResults: 200 });
                    const totalBytes = files.reduce((sum, f) => sum + Number(f.metadata?.size || 0), 0);
                    metrics.st_store = Number((totalBytes / GB).toFixed(5));
                    metrics.st_ops = files.length;
                }
            } catch (_) {}
        }

        if (projectId) {
            try {
                const token = await getGcpAccessToken();
                const billingInfoRes = await axios.get(
                    `https://cloudbilling.googleapis.com/v1/projects/${encodeURIComponent(projectId)}/billingInfo`,
                    { headers: { Authorization: `Bearer ${token}` }, timeout: 8000 }
                ).catch(() => null);

                billingEnabled = billingInfoRes?.data?.billingEnabled === true;

                if (billingEnabled) {
                    plan = "Blaze";
                    const safeMetric = async (type, opts) => {
                        try {
                            return await queryCloudMonitoring(projectId, token, type, opts);
                        } catch (err) {
                            const msg = err.response?.data?.error?.message || err.message || "Monitoring query failed";
                            if (!warnings.includes(msg)) warnings.push(msg);
                            return null;
                        }
                    };

                    const [
                        rtdbBytes, rtdbSentBytes, rtdbConns, rtdbRules,
                        fsReads, fsWrites, fsDeletes, fsRules,
                        fnInv, fnTimeMs, fnEgressBytes,
                        stBytes, stSentBytes, stOps
                    ] = await Promise.all([
                        safeMetric("firebasedatabase.googleapis.com/storage/total_bytes", { startTime: dayStart, endTime, aligner: "ALIGN_MEAN", mode: "latest" }),
                        safeMetric("firebasedatabase.googleapis.com/network/sent_bytes_count", { startTime: monthStart, endTime, aligner: "ALIGN_SUM", mode: "sum" }),
                        safeMetric("firebasedatabase.googleapis.com/network/active_connections", { startTime: dayStart, endTime, aligner: "ALIGN_MAX", mode: "latest" }),
                        safeMetric("firebasedatabase.googleapis.com/rules/evaluation_count", { startTime: dayStart, endTime, aligner: "ALIGN_SUM", mode: "sum" }),
                        safeMetric("firestore.googleapis.com/document/read_ops_count", { startTime: monthStart, endTime, aligner: "ALIGN_SUM", mode: "sum" }),
                        safeMetric("firestore.googleapis.com/document/write_ops_count", { startTime: monthStart, endTime, aligner: "ALIGN_SUM", mode: "sum" }),
                        safeMetric("firestore.googleapis.com/document/delete_ops_count", { startTime: monthStart, endTime, aligner: "ALIGN_SUM", mode: "sum" }),
                        safeMetric("firestore.googleapis.com/rules/evaluation_count", { startTime: monthStart, endTime, aligner: "ALIGN_SUM", mode: "sum" }),
                        safeMetric("cloudfunctions.googleapis.com/function/execution_count", { startTime: monthStart, endTime, aligner: "ALIGN_SUM", mode: "sum" }),
                        safeMetric("cloudfunctions.googleapis.com/function/execution_times", { startTime: dayStart, endTime, aligner: "ALIGN_MEAN", mode: "mean" }),
                        safeMetric("cloudfunctions.googleapis.com/function/network_egress", { startTime: monthStart, endTime, aligner: "ALIGN_SUM", mode: "sum" }),
                        safeMetric("storage.googleapis.com/storage/total_bytes", { startTime: dayStart, endTime, aligner: "ALIGN_MEAN", mode: "latest" }),
                        safeMetric("storage.googleapis.com/network/sent_bytes_count", { startTime: monthStart, endTime, aligner: "ALIGN_SUM", mode: "sum" }),
                        safeMetric("storage.googleapis.com/api/request_count", { startTime: monthStart, endTime, aligner: "ALIGN_SUM", mode: "sum" })
                    ]);

                    if (rtdbBytes !== null) metrics.rtdb_store = Number((rtdbBytes / GB).toFixed(4));
                    if (rtdbSentBytes !== null) metrics.rtdb_dl = Number((rtdbSentBytes / GB).toFixed(4));
                    if (rtdbConns !== null) metrics.rtdb_conn = Math.max(activeConns, Math.round(rtdbConns));
                    if (rtdbRules !== null) metrics.rtdb_rules = Math.round(rtdbRules);

                    if (fsReads !== null) metrics.fs_reads = Math.round(fsReads);
                    if (fsWrites !== null) metrics.fs_writes = Math.round(fsWrites);
                    if (fsDeletes !== null) metrics.fs_deletes = Math.round(fsDeletes);
                    if (fsRules !== null) metrics.fs_rules = Math.round(fsRules);
                    metrics.fs_load = Math.round((metrics.fs_reads + metrics.fs_writes) / Math.max(1, now.getUTCDate() * 86400));

                    if (fnInv !== null) metrics.fn_inv = Math.round(fnInv);
                    if (fnTimeMs !== null && fnTimeMs > 0) metrics.fn_load = Math.round(fnTimeMs);
                    if (fnEgressBytes !== null) metrics.fn_egress = Number((fnEgressBytes / GB).toFixed(4));
                    metrics.fn_gbs = Math.round(metrics.fn_inv * ((metrics.fn_load || 150) / 1000) * 0.25);
                    metrics.fn_rules = metrics.fn_inv;

                    if (stBytes !== null) metrics.st_store = Number((stBytes / GB).toFixed(4));
                    if (stSentBytes !== null) metrics.st_dl = Number((stSentBytes / GB).toFixed(4));
                    if (stOps !== null) {
                        metrics.st_ops = Math.round(stOps);
                        metrics.st_rules = Math.round(stOps);
                    }

                    const anyMonitoringHit = [rtdbBytes, rtdbSentBytes, fsReads, fnInv, stBytes].some(v => v !== null);
                    if (anyMonitoringHit) {
                        source = "Cloud Monitoring & Billing API (Blaze Plan)";
                    } else {
                        await populateSparkFallback();
                    }
                } else {
                    await populateSparkFallback();
                }
            } catch (gcpErr) {
                warnings.push(gcpErr.message);
                await populateSparkFallback();
            }
        } else {
            await populateSparkFallback();
        }

        const payload = {
            success: true,
            projectId: projectId || null,
            plan,
            source,
            fxRate,
            billingEnabled,
            warnings,
            metrics,
            syncedAt: endTime
        };

        _firebaseUsageCache = { data: payload, updatedAt: nowMs };
        res.set("Cache-Control", "no-store");
        return res.json(payload);
    } catch (e) {
        console.error("[FIREBASE USAGE]", e);
        return res.status(500).json({ error: "Failed to load Firebase usage telemetry" });
    }
});

// ============================================
// AI INTEGRATION FOR NAME VALIDATION
// ============================================
// ============================================
// NVIDIA API + KIMI K2.5 INTEGRATION
// ============================================
const NVIDIA_API_KEY = process.env.NVIDIA_API_KEY;
const NVIDIA_BASE_URL = 'https://integrate.api.nvidia.com/v1';

if (!NVIDIA_API_KEY) {
    console.warn('⚠️ NVIDIA_API_KEY not set. AI name validation will be disabled.');
}

// ============================================
// DEVICE-BASED RATE LIMITING (2 ATTEMPTS PER DEVICE)
// ============================================
const deviceValidationStore = new Map();

setInterval(() => {
    const now = Date.now();
    const oneHourAgo = now - (60 * 60 * 1000);

    for (const [deviceId, data] of deviceValidationStore.entries()) {
        if (data.lastAttempt < oneHourAgo) {
            deviceValidationStore.delete(deviceId);
        }
    }
}, 30 * 60 * 1000);

function getDeviceFingerprint(req, res) {
    return getOrSetDeviceToken(req, res);
}

function checkDeviceLimit(req, res) {
    const deviceId = getDeviceFingerprint(req, res);
    const now = Date.now();
    const oneHourAgo = now - (60 * 60 * 1000);

    let record = deviceValidationStore.get(deviceId);

    if (record && record.lastAttempt < oneHourAgo) {
        deviceValidationStore.delete(deviceId);
        record = null;
    }

    if (!record) {
        return { deviceId, attempts: 0, remaining: 2, limit: 2, limited: false };
    }

    return { deviceId, attempts: record.count, remaining: Math.max(0, 2 - record.count), limit: 2, limited: record.count >= 2 };
}

function trackDeviceAttempt(req, res) {
    const deviceId = getDeviceFingerprint(req, res);
    const now = Date.now();

    let record = deviceValidationStore.get(deviceId);
    if (!record) record = { count: 0, firstAttempt: now };

    record.count++;
    record.lastAttempt = now;
    deviceValidationStore.set(deviceId, record);

    return { attempts: record.count, remaining: Math.max(0, 2 - record.count), limited: record.count >= 2 };
}

/**
 * Validates a name using AI - NO FALLBACK
 * @returns {Promise<Object>} Validation result or throws error
 */
// ============================================
// VALIDATE NAME WITH KIMI K2.5 (NVIDIA)
// ============================================
async function validateNameWithKimi(name) {
    if (!NVIDIA_API_KEY) {
        throw new Error('NVIDIA_API_KEY not configured');
    }

    const cleanName = sanitizeInput(name).trim();

    const prompt = `Role: Act as an expert in Global Onomastics (the study of names) and Forensic Linguistics.
Task: Analyze the provided "${cleanName}" to determine the likelihood that it is a legitimate human name versus a fake, bot-generated, or "keyboard-mash" string.

Evaluation Criteria:
- Cultural Plausibility: Determine if the name follows phonetic and structural patterns of any known global culture (Filipino, English, Spanish, Chinese, etc.)
- Entropy Analysis: Analyze the character distribution - real names have natural letter patterns
- Length vs. Structure: Assess if the name length is justified by cultural standards (Filipino names often have 2-3 parts: First, Middle, Last)
- Forbidden Patterns: Flag names that are placeholder text (e.g., "asdf", "test"), repeated characters (e.g., "aaaa"), or offensive content

Scoring: The score is linked if the name was real. Therefore, scoring is based on realness of the name.

Input String to Analyze: "${cleanName}"

Response Format (JSON only - no markdown, no extra text):
{
 "confidence_score": (Integer 1-100),
 "classification": "Real" | "Suspicious" | "Gibberish",
 "reasoning": "Short 1-sentence explanation of why the score was given.",
 "is_culturally_valid": (Boolean)
}

NOTE: FILTER BAD WORDS, SLANG AND OTHER INAPPROPRIATE NAMES AND SURNAMES. DECLINE NICKNAMES AND USERNAMES.`;

    try {
        const response = await axios.post(
            `${NVIDIA_BASE_URL}/chat/completions`,
            {
                model: "moonshotai/kimi-k2.6",
                messages: [
                    {
                        role: "system",
                        content: "You are an expert in Global Onomastics and Forensic Linguistics. Analyze names for legitimacy and respond only in the requested JSON format."
                    },
                    {
                        role: "user",
                        content: prompt
                    }
                ],
                max_tokens: 512,
                temperature: 0.1,
                top_p: 0.8,
                stream: false,
                chat_template_kwargs: { thinking: false }
            },
            {
                headers: {
                    'Authorization': `Bearer ${NVIDIA_API_KEY}`,
                    'Content-Type': 'application/json',
                    'Accept': 'application/json'
                },
                timeout: 15000
            }
        );

        const textResponse = response.data?.choices?.[0]?.message?.content;

        if (!textResponse) {
            const rawResponse = JSON.stringify(response.data);
            throw new Error(`Empty response from Kimi. Raw response: "${rawResponse.substring(0, 500)}"`);
        }

        // Clean JSON safely
        let cleanJson = textResponse
            .replace(/```json\s*/gi, '')
            .replace(/```\s*/g, '')
            .trim();

        const jsonMatch = cleanJson.match(/\{[\s\S]*\}/);
        if (!jsonMatch) {
            throw new Error(`No JSON found in response. AI responded: "${textResponse.substring(0, 500)}"`);
        }

        let result;
        try {
            result = JSON.parse(jsonMatch[0]);
        } catch (parseError) {
            throw new Error(`Failed to parse JSON. AI responded: "${textResponse.substring(0, 500)}"`);
        }

        if (
            typeof result.confidence_score !== 'number' ||
            !result.classification ||
            !result.reasoning
        ) {
            throw new Error(`Invalid response structure from Kimi. AI responded: "${textResponse.substring(0, 500)}"`);
        }

        result.confidence_score = Math.max(1, Math.min(100, result.confidence_score));

        console.log(`[KIMI-NVIDIA] "${cleanName.substring(0, 2)}***" -> ${result.confidence_score}% (${result.classification})`);

        return {
            success: true,
            confidence_score: result.confidence_score,
            classification: result.classification,
            reasoning: result.reasoning,
            is_culturally_valid: result.is_culturally_valid ?? result.confidence_score >= 70,
            name: cleanName,
            source: 'kimi-nvidia'
        };

    } catch (error) {
        // If it's already a custom error with AI response included, re-throw it
        if (error.message && error.message.includes('AI responded:')) {
            throw error;
        }

        // Extract AI response text from various error shapes
        let aiResponseText = 'No response text available';

        if (error.response?.data?.choices?.[0]?.message?.content) {
            aiResponseText = error.response.data.choices[0].message.content;
        } else if (error.response?.data?.error?.message) {
            aiResponseText = error.response.data.error.message;
        } else if (error.response?.data) {
            aiResponseText = JSON.stringify(error.response.data);
        }

        console.error('[KIMI-NVIDIA ERROR]', error.response?.data || error.message);
        throw new Error(`Kimi validation failed. AI responded: "${aiResponseText.substring(0, 500)}"`);
    }
}

// ============================================
// AI NAME VALIDATION ENDPOINT (2 ATTEMPTS PER DEVICE)
// ============================================
app.post("/ai/validate-name", requireAIServiceOnly, async (req, res) => {
    try {
        const { name } = req.body;

        if (!name || typeof name !== 'string') {
            return res.status(400).json({
                error: "Name is required",
                requires_facilitator: true,
                facilitator_message: "No name provided. Please try again or request manual verification."
            });
        }

        const limitCheck = checkDeviceLimit(req, res);

        if (limitCheck.limited) {
            return res.status(429).json({
                error: "Validation limit reached",
                requires_facilitator: true,
                attempts_used: limitCheck.attempts,
                facilitator_message: "You've used both validation attempts on this device. Your request will be forwarded to a technical facilitator for manual verification."
            });
        }

        trackDeviceAttempt(req, res);

        try {
            const validation = await validateNameWithKimi(name);
            const requiresFacilitator = validation.confidence_score < 85;

            console.log(`[AI] Device ${limitCheck.deviceId} - Attempt ${limitCheck.attempts + 1}/2 - Score: ${validation.confidence_score}%`);

            res.json({
                success: true,
                validation: {
                    ...validation,
                    requires_facilitator: requiresFacilitator,
                    attempts_used: limitCheck.attempts + 1,
                    attempts_remaining: Math.max(0, 1 - limitCheck.attempts),
                    facilitator_message: requiresFacilitator
                        ? `Since the likelihood of your name being legitimate is ${validation.confidence_score}% because ${validation.reasoning.toLowerCase()} I have to direct the verification to a technical facilitator.`
                        : `Following a successful validation with a ${validation.confidence_score}% match probability regarding ${validation.reasoning.toLowerCase()} your profile has been formally registered in the system.`
                }
            });
        } catch (geminiError) {
            console.error('[AI] Failed, directing to facilitator:', geminiError.message);

            res.status(503).json({
                error: "Validation service unavailable",
                requires_facilitator: true,
                attempts_used: limitCheck.attempts + 1,
                attempts_remaining: Math.max(0, 1 - limitCheck.attempts),
                facilitator_message: "The AI validation service is currently unavailable. Your request will be forwarded to a technical facilitator for manual verification.",
                gemini_error: process.env.NODE_ENV === 'development' ? geminiError.message : undefined
            });
        }

    } catch (error) {
        console.error('[AI VALIDATION] Error:', error);

        if (res.headersSent) return;

        res.status(500).json({
            error: "Validation failed",
            requires_facilitator: true,
            facilitator_message: "An unexpected error occurred. Your request will be forwarded to a technical facilitator for manual verification."
        });
    }
});

// ============================================
// GET DEVICE VALIDATION STATUS
// ============================================
app.get("/ai/validation-status", requireAIServiceOnly, (req, res) => {
    const status = checkDeviceLimit(req, res);

    res.json({
        success: true,
        attempts_used: status.attempts,
        attempts_remaining: status.remaining,
        limit: 2,
        can_validate: !status.limited,
        message: status.limited
            ? "You have used both validation attempts. Manual verification required."
            : `You have ${status.remaining} validation ${status.remaining === 1 ? 'attempt' : 'attempts'} remaining.`
    });
});

// ============================================
// MANUAL VERIFICATION SUBMISSION
// ============================================
app.get("/admin/manual-verifications", async (req, res) => {
    try {
        const status = sanitizeInput(req.query.status || "PENDING").toUpperCase();
        const snap = await db.collection("manual_verifications")
            .where("status", "==", status)
            .orderBy("submittedAt", "desc")
            .limit(100)
            .get();

        const items = snap.docs.map((d) => ({
            id: d.id,
            ...d.data(),
            submittedAt: d.data().submittedAt?.toDate ? d.data().submittedAt.toDate().toISOString() : null
        }));
        return res.json({ success: true, items });
    } catch (e) {
        console.error("[GET /admin/manual-verifications]", e);
        return res.status(500).json({ error: "Failed to load manual verifications." });
    }
});

app.post("/admin/manual-verifications/:id/approve", async (req, res) => {
    try {
        const reqRef = db.collection("manual_verifications").doc(req.params.id);
        const reqSnap = await reqRef.get();
        if (!reqSnap.exists) return res.status(404).json({ error: "Verification request not found." });

        const data = reqSnap.data();
        if (data.status === "APPROVED") {
            return res.json({ success: true, alreadyApproved: true, lvn: decryptLVN(data.issuedLvnEncrypted), accessCode: decryptAccessCode(data.issuedAccessCodeEncrypted) });
        }

        const targetGrade = String(parseInt(data.grade));
        const upperSection = String(data.section || "").toUpperCase().trim();
        const cleanName = String(req.body.correctedName || data.name || "").toUpperCase().trim();

        const [sectionData, gradePrefix] = await Promise.all([
            getOrGenerateCode("section_data", `${targetGrade}_${upperSection}`),
            getOrGenerateCode("grade_prefix", targetGrade)
        ]);

        const lvn = `${gradePrefix}${sectionData.prefix}${crypto.randomInt(1000000, 9999999)}`;
        const hashedLVN = hashLVN(lvn);
        const bcryptCode = await bcrypt.hash(sectionData.access_code.toUpperCase(), 10);
        const encryptedCode = encryptAccessCode(sectionData.access_code);

        const batch = db.batch();
        batch.set(db.collection("voters").doc(hashedLVN), {
            lvnEncrypted: encryptLVN(lvn),
            lvnLast4: lvn.slice(-4),
            name: cleanName,
            nameKey: cleanName,
            grade: targetGrade,
            section: upperSection,
            code: bcryptCode,
            codeHash: encryptedCode,
            hasVoted: false,
            addedAt: admin.firestore.FieldValue.serverTimestamp()
        });

        batch.update(reqRef, {
            status: "APPROVED",
            approvedBy: req.user?.email || "admin",
            approvedAt: admin.firestore.FieldValue.serverTimestamp(),
            voterId: hashedLVN,
            issuedLvnEncrypted: encryptLVN(lvn),
            issuedAccessCodeEncrypted: encryptedCode
        });

        await batch.commit();

        VotersStaticCache.data.push({
            id: hashedLVN,
            lvnMasked: `\u2022\u2022\u2022\u2022${lvn.slice(-4)}`,
            lvnLast4: lvn.slice(-4),
            name: cleanName,
            grade: targetGrade,
            section: upperSection,
            codeHash: encryptedCode,
            addedAt: new Date().toISOString()
        });

        await logAdminAction(req, "APPROVE_MANUAL_VERIFICATION", { verificationId: req.params.id, voterId: hashedLVN });
        return res.json({
            success: true,
            voterId: hashedLVN,
            name: cleanName,
            grade: targetGrade,
            section: upperSection,
            lvn,
            accessCode: sectionData.access_code
        });
    } catch (e) {
        return res.status(500).json({ error: "Failed to approve manual verification." });
    }
});

app.get("/ai/manual-verification/:id/status", requireAIServiceOnly, async (req, res) => {
    try {
        const doc = await db.collection("manual_verifications").doc(req.params.id).get();
        if (!doc.exists) return res.status(404).json({ error: "Not found" });
        const d = doc.data();
        if (d.status !== "APPROVED") {
            return res.json({ status: d.status || "PENDING" });
        }
        return res.json({
            status: "APPROVED",
            name: d.name,
            grade: d.grade,
            section: d.section,
            lvn: decryptLVN(d.issuedLvnEncrypted),
            accessCode: decryptAccessCode(d.issuedAccessCodeEncrypted)
        });
    } catch (e) {
        return res.status(500).json({ error: "Status check failed" });
    }
});

app.post("/ai/manual-verification", requireAIServiceOnly, async (req, res) => {
    try {
        const electionConfig = await getUnifiedElectionConfig(false);
        const regAuth = ElectionMgmt.authorizeRegistrationAction({ config: electionConfig, nowMs: Date.now() });
        if (!regAuth.allowed) {
            return res.status(regAuth.status).json({ error: regAuth.error, code: regAuth.code });
        }
        const { name, grade, section, reason, validationScore, geminiReasoning } = req.body;

        if (!name || !grade || !section) {
            return res.status(400).json({ error: "Name, grade, and section are required" });
        }

        const verificationRef = await db.collection("manual_verifications").add({
            name: sanitizeInput(name),
            grade: sanitizeInput(grade),
            section: sanitizeInput(section),
            reason: sanitizeInput(reason || 'AI flagged for manual review'),
            validationScore: validationScore || null,
            geminiReasoning: geminiReasoning || null,
            status: 'PENDING',
            submittedAt: admin.firestore.FieldValue.serverTimestamp(),
            source: 'AI_ASSISTANT'
        });

        await alertManager.createAlert(
            'script_error',
            'minor',
            '📋 Manual Verification Requested',
            `${name} (Grade ${grade}-${section}) requires manual verification.`,
            { verificationId: verificationRef.id, reason: reason || 'AI flagged', validationScore },
            24 * 60 * 60 * 1000
        );

        res.json({
            success: true,
            message: "Your request has been forwarded to a technical facilitator for manual verification.",
            verificationId: verificationRef.id
        });

    } catch (error) {
        console.error('[MANUAL VERIFICATION] Error:', error);
        res.status(500).json({ error: "Failed to submit manual verification request" });
    }
});

// --- Routes the front ends call (audit F4) ---------------------------------
// A voter may ask only "was MY ballot recorded?" - a boolean, never a receipt or choices.
app.get("/vote/status", requireAuth, requireRole("voter"), async (req, res) => {
    try {
        const snap = await db.collection("voters").doc(req.user.uid).get();
        res.set("Cache-Control", "no-store");
        return res.json({ recorded: snap.exists && snap.data().hasVoted === true });
    } catch (e) {
        return res.status(500).json({ error: "Status unavailable" });
    }
});

app.post("/admin/logout", async (req, res) => {
    try {
        const decoded = req.user;
        if (decoded?.jti) await revokeJti(decoded.jti);
        res.clearCookie("__session", { httpOnly: true, secure: true, sameSite: "none", path: "/" });
        return res.json({ success: true });
    } catch (e) {
        return res.status(500).json({ error: "Logout failed" });
    }
});

// (legacy unauthenticated GET /recovery/status removed: it returned receipts to anyone holding an 8-char ref.
//  Replaced by authenticated POST /recovery/status in qr-recovery.js)

app.post("/adviser-alerts", async (req, res) => {
    try {
        const body = req.body || {};
        await db.collection("adviser_alerts").add({
            alertId: sanitizeInput(String(body.alertId || "")),
            type: sanitizeInput(String(body.type || "CONNECTION_INTERRUPTED")),
            session: body.session || {},
            connection: body.connection || {},
            ballot: body.ballot || {},
            createdAt: admin.firestore.FieldValue.serverTimestamp()
        });
        return res.json({ delivered: true });
    } catch (e) {
        return res.status(500).json({ delivered: false });
    }
});

// Explicit "not implemented" (501) for remaining legacy stubs
app.all(["/admin/settings/submission-timer", "/admin/activate-queue"],
    (req, res) => res.status(501).json({ error: "Not implemented on this server.", code: "NOT_IMPLEMENTED", delivered: false })
);

// One-time privacy migration: removes voter->ballot linkage that earlier versions stored.
// Run once, BEFORE the election (it refuses to run while voting is live).
app.post("/admin/privacy/scrub", requireRole("superadmin"), async (req, res) => {
    try {
        if (liveSystemStatus.isLive === true) {
            return res.status(409).json({ error: "Stop the election before running the privacy scrub." });
        }
        let scrubbed = 0;
        for (;;) {
            const snap = await db.collection("voters").orderBy("lastBallotId").limit(400).get();
            if (snap.empty) break;
            const batch = db.batch();
            snap.docs.forEach((d) => batch.update(d.ref, {
                lastBallotId: admin.firestore.FieldValue.delete(),
                receipt: admin.firestore.FieldValue.delete()
            }));
            await batch.commit();
            scrubbed += snap.size;
        }
        await deleteCollectionInBatches(db.collection("receipt_recovery"), 400); // legacy plaintext receipts
        await logAdminAction(req, "PRIVACY_SCRUB", { scrubbed });
        return res.json({ success: true, votersScrubbed: scrubbed });
    } catch (e) {
        console.error("Privacy scrub error:", e);
        return res.status(500).json({ error: "Scrub failed" });
    }
});

// Final error handler: no stack traces to clients, no hung requests.
app.use((err, req, res, next) => {
    if (res.headersSent) return next(err);
    if (err?.message?.startsWith?.("CORS Policy")) return res.status(403).json({ error: "Origin not allowed" });
    if (err?.type === "entity.too.large") return res.status(413).json({ error: "Request too large" });
    if (err?.type === "entity.parse.failed") return res.status(400).json({ error: "Malformed JSON" });
    console.error("[ROUTE ERROR]", req.method, req.path, err?.message);
    return res.status(500).json({ error: "Internal server error" });
});

const PORT = process.env.PORT || 3000;

(async () => {
    try {
        console.log("🔄 Initializing system cache...");

        await ensureSystemReady();

        console.log("✅ System cache ready");

        app.listen(PORT, () => {
            console.log(`🚀 Server running on port ${PORT}`);
        });

    } catch (err) {
        console.error("❌ Startup initialization failed:", err);
        process.exit(1);
    }
})();
