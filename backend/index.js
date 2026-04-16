const express = require("express");
const cors = require("cors");
const cookieParser = require("cookie-parser");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const mongoSanitize = require("express-mongo-sanitize");
const xss = require("xss-clean");
const morgan = require("morgan");
const winston = require("winston");
const path = require("path");
const useragent = require("useragent");
const fs = require("fs");
require("dotenv").config();

const connectDB = require("./config/db");
const router = require("./routes");

const app = express();

/* =======================
   ENV
======================= */
const NODE_ENV = process.env.NODE_ENV || "development";
const PORT = process.env.PORT || 8080;

/* =======================
   TRUST PROXY (PROD ONLY)
======================= */
if (NODE_ENV === "production") {
  app.set("trust proxy", true);
}

/* =======================
   ALLOWED ORIGINS
======================= */
const allowedOrigins =
  NODE_ENV === "production"
    ? ["https://domanhhung.id.vn", "https://api.domanhhung.id.vn"]
    : [
        "http://localhost:3000",
        "http://localhost:5173",
        "http://127.0.0.1:3000",
      ];

const vnpayDomain = "https://sandbox.vnpayment.vn";

/* =======================
   CORS (CUSTOM)
======================= */
app.use((req, res, next) => {
  const origin = req.headers.origin;

  if (allowedOrigins.includes(origin)) {
    res.header("Access-Control-Allow-Origin", origin);
  }

  res.header(
    "Access-Control-Allow-Headers",
    "Origin, X-Requested-With, Content-Type, Accept, Authorization"
  );
  res.header("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS");
  res.header("Access-Control-Allow-Credentials", "true");

  if (req.method === "OPTIONS") return res.sendStatus(200);
  next();
});

/* =======================
   HELMET + CSP
======================= */
app.use(
  helmet({
    frameguard: { action: "deny" },
    contentSecurityPolicy: {
      directives: {
        defaultSrc: ["'self'"],
        scriptSrc: [
          "'self'",
          "'unsafe-inline'",
          vnpayDomain,
          "https://static.cloudflareinsights.com",
        ],
        styleSrc: ["'self'", "'unsafe-inline'", vnpayDomain],
        imgSrc: ["'self'", "data:", "https://images.unsplash.com", vnpayDomain],
        connectSrc: [
          "'self'",
          ...allowedOrigins,
          vnpayDomain,
          "https://static.cloudflareinsights.com",
        ],
        frameSrc: [vnpayDomain],
      },
    },
  })
);

/* =======================
   BODY + SECURITY
======================= */
app.use(express.json({ limit: "10kb" }));
app.use(cookieParser());
app.use(mongoSanitize());
app.use(xss());

/* =======================
   RATE LIMIT
======================= */
app.use(
  "/api",
  rateLimit({
    windowMs: 15 * 60 * 1000,
    max: 100,
    message: {
      success: false,
      message: "Quá nhiều request, thử lại sau.",
    },
  })
);

/* =======================
   LOGGING SETUP
======================= */
const logDir = path.join(__dirname, "logs");
if (!fs.existsSync(logDir)) fs.mkdirSync(logDir);

const logger = winston.createLogger({
  format: winston.format.combine(
    winston.format.timestamp(),
    winston.format.printf(
      (info) =>
        `${info.timestamp} [${info.level.toUpperCase()}] ${info.message}`
    )
  ),
  transports: [
    new winston.transports.File({
      filename: path.join(logDir, "error.log"),
      level: "error",
    }),
    new winston.transports.File({
      filename: path.join(logDir, "combined.log"),
    }),
    new winston.transports.Console(),
  ],
});

/* =======================
   WAF BASIC
======================= */
app.use((req, res, next) => {
  const suspiciousPatterns = [
    "<script>",
    "DROP TABLE",
    "UNION SELECT",
    "1=1",
    "../",
    "passwd",
  ];

  const payload =
    JSON.stringify(req.body) + JSON.stringify(req.query) + req.originalUrl;

  if (suspiciousPatterns.some((p) => payload.includes(p))) {
    const agent = useragent.parse(req.headers["user-agent"]);
    logger.warn(
      `WAF BLOCK | IP: ${req.ip} | UA: ${agent.toString()} | URL: ${
        req.originalUrl
      }`
    );
    return res.status(403).json({
      success: false,
      message: "Request bị chặn bởi hệ thống bảo mật.",
    });
  }
  next();
});

/* =======================
   HTTP LOG
======================= */
app.use(
  morgan("combined", {
    stream: { write: (msg) => logger.info(msg.trim()) },
  })
);

/* =======================
   ROUTES
======================= */
app.use("/api", router);

/* =======================
   GLOBAL ERROR
======================= */
app.use((err, req, res, next) => {
  logger.error(`${err.message} | ${req.originalUrl}`);
  res.status(500).json({
    success: false,
    message: "Lỗi hệ thống",
  });
});

/* =======================
   START SERVER
======================= */
(async () => {
  try {
    await connectDB();
    console.log("✅ MongoDB connected");
    app.listen(PORT, () =>
      console.log(`🚀 Server running on http://localhost:${PORT} (${NODE_ENV})`)
    );
  } catch (err) {
    logger.error(err.message);
    process.exit(1);
  }
})();
