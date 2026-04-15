const express = require("express");
const bcrypt = require("bcryptjs");
const fs = require("fs");
const rateLimit = require("express-rate-limit");
const helmet = require("helmet");
const cors = require("cors");
const cookieParser = require("cookie-parser");
const crypto = require("crypto");

const ENABLE_CSRF = false;

const app = express();
const PORT = 3001;

/* ================= BASIC ================= */
app.use(express.json());
app.use(express.static("public"));
app.use(cookieParser());

/* ================= SECURITY HEADERS ================= */
app.use(helmet());

app.use(
  helmet.contentSecurityPolicy({
    directives: {
      defaultSrc: ["'self'"],
      scriptSrc: ["'self'"],
      objectSrc: ["'none'"],
      upgradeInsecureRequests: [],
    },
  })
);

app.use(
  helmet.hsts({
    maxAge: 31536000,
    includeSubDomains: true,
  })
);

/* ================= CORS ================= */
app.use(
  cors({
    origin: "http://localhost:3001",
    credentials: true,
  })
);

/* ================= RATE LIMIT ================= */
const limiter = rateLimit({
  windowMs: 60 * 1000,
  max: 5,
  message: { message: "Too many attempts, try again later" },
});

app.use("/login", limiter);

/* ================= API KEY ================= */
const API_KEY = "mysecurekey123";

function checkApiKey(req, res, next) {
  const key = req.headers["x-api-key"];

  if (key !== API_KEY) {
    return res.status(403).json({ message: "Forbidden" });
  }

  next();
}

/* ================= CSRF SYSTEM (FIXED & CLEAN) ================= */
let csrfStore = "";

app.get("/csrf-token", (req, res) => {
  csrfStore = crypto.randomBytes(24).toString("hex");

  res.cookie("csrf_token", csrfStore, {
    httpOnly: false,
    sameSite: "lax",
  });

  res.json({ csrfToken: csrfStore });
});

/* function verifyCSRF(req, res, next) {
  const headerToken = req.headers["x-csrf-token"];
  const cookieToken = req.cookies["csrf_token"];

  if (!headerToken || !cookieToken) {
    return res.status(403).json({ message: "Missing CSRF token" });
  }

  if (headerToken !== cookieToken || headerToken !== csrfStore) {
    return res.status(403).json({ message: "Invalid CSRF token" });
  }

  next();
}

/* ================= DATABASE ================= */
const DB_FILE = "./users.json";

function loadUsers() {
  try {
    if (!fs.existsSync(DB_FILE)) return [];
    return JSON.parse(fs.readFileSync(DB_FILE));
  } catch {
    return [];
  }
}

function saveUsers(users) {
  fs.writeFileSync(DB_FILE, JSON.stringify(users, null, 2));
}

function findUser(username) {
  return loadUsers().find((u) => u.username === username);
}

function addUser(username, passwordHash) {
  const users = loadUsers();
  users.push({ username, passwordHash });
  saveUsers(users);
}

/* ================= LOGGING ================= */
function logEvent(message) {
  fs.appendFileSync(
    "security.log",
    `[${new Date().toISOString()}] ${message}\n`
  );
}

/* ================= BRUTE FORCE TRACKING ================= */
let failedAttempts = {};

/* ================= REGISTER ================= */
app.post("/register", checkApiKey, async (req, res) => {
  const { username, password } = req.body;

  if (
    typeof username !== "string" ||
    username.length < 3 ||
    typeof password !== "string" ||
    password.length < 5
  ) {
    return res.status(400).json({ message: "Invalid input" });
  }

  if (findUser(username)) {
    logEvent(`REGISTER FAILED - exists: ${username}`);
    return res.status(400).json({ message: "User already exists" });
  }

  const hash = await bcrypt.hash(password, 10);
  addUser(username, hash);

  logEvent(`REGISTER SUCCESS - ${username}`);
  res.json({ message: "Registered successfully" });
});

/* ================= LOGIN ================= */
app.post("/login", checkApiKey, async (req, res) => {
  const { username, password } = req.body;

  if (!username || !password) {
    return res.status(400).json({ message: "Fields required" });
  }

  const user = findUser(username);

  if (!user) {
    logEvent(`LOGIN FAILED - not found: ${username}`);
    return res.status(400).json({ message: "User not found" });
  }

  const match = await bcrypt.compare(password, user.passwordHash);

  if (!match) {
    failedAttempts[username] = (failedAttempts[username] || 0) + 1;

    logEvent(`LOGIN FAILED (${failedAttempts[username]}) - ${username}`);

    return res.status(401).json({ message: "Invalid password" });
  }

  failedAttempts[username] = 0;

  logEvent(`LOGIN SUCCESS - ${username}`);
  res.json({ message: "Login successful" });
});

/* ================= START ================= */
app.listen(PORT, () => {
  console.log(`Server running on http://localhost:${PORT}`);
});