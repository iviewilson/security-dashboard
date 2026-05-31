import { useState } from "react";

const COLORS = {
  bg: "#0a0e1a",
  panel: "#0f1629",
  border: "#1a2540",
  accent: "#1a6cff",
  accentGlow: "rgba(26,108,255,0.15)",
  green: "#00d4a0",
  red: "#ff4d6d",
  yellow: "#ffd60a",
  text: "#e8eaf6",
  muted: "#4a5580",
  grid: "rgba(26,108,255,0.04)",
};

const Badge = ({ color, children }) => (
  <span style={{
    background: `${color}22`,
    color,
    border: `1px solid ${color}44`,
    padding: "2px 10px",
    borderRadius: 4,
    fontSize: 11,
    fontWeight: 600,
    letterSpacing: "0.1em",
    textTransform: "uppercase",
  }}>{children}</span>
);

const Panel = ({ children, style = {} }) => (
  <div style={{
    background: COLORS.panel,
    border: `1px solid ${COLORS.border}`,
    borderRadius: 12,
    padding: "1.5rem",
    ...style,
  }}>{children}</div>
);

const SectionTitle = ({ children }) => (
  <div style={{
    fontFamily: "'Space Mono', monospace",
    fontSize: 10,
    letterSpacing: "0.25em",
    textTransform: "uppercase",
    color: COLORS.accent,
    marginBottom: "1rem",
    display: "flex",
    alignItems: "center",
    gap: 8,
  }}>
    <span style={{ width: 20, height: 1, background: COLORS.accent, display: "inline-block" }} />
    {children}
  </div>
);

// ── IP REPUTATION CHECKER ──
function IPChecker() {
  const [ip, setIp] = useState("");
  const [result, setResult] = useState(null);
  const [loading, setLoading] = useState(false);

  const knownMalicious = ["221.181.185.159", "185.220.101.45", "194.165.16.11", "45.142.212.100"];
  const knownSafe = ["8.8.8.8", "1.1.1.1", "208.67.222.222", "9.9.9.9"];

  const checkIP = () => {
    if (!ip.trim()) return;
    setLoading(true);
    setResult(null);
    setTimeout(() => {
      const isMalicious = knownMalicious.includes(ip.trim());
      const isSafe = knownSafe.includes(ip.trim());
      if (isMalicious) {
        setResult({
          status: "MALICIOUS",
          color: COLORS.red,
          risk: "HIGH",
          details: [
            { label: "Threat Type", value: "C2 Server / Port Scanner" },
            { label: "Country", value: "Unknown" },
            { label: "ISP", value: "Suspicious Network" },
            { label: "Reports", value: "47 abuse reports" },
            { label: "Last Seen", value: "Active — within 24hrs" },
          ],
          action: "BLOCK IMMEDIATELY",
        });
      } else if (isSafe) {
        setResult({
          status: "CLEAN",
          color: COLORS.green,
          risk: "LOW",
          details: [
            { label: "Threat Type", value: "None detected" },
            { label: "Country", value: "United States" },
            { label: "ISP", value: "Google LLC / Cloudflare" },
            { label: "Reports", value: "0 abuse reports" },
            { label: "Last Seen", value: "No malicious activity" },
          ],
          action: "ALLOW",
        });
      } else {
        setResult({
          status: "UNKNOWN",
          color: COLORS.yellow,
          risk: "MEDIUM",
          details: [
            { label: "Threat Type", value: "Unverified" },
            { label: "Country", value: "Undetermined" },
            { label: "ISP", value: "Unknown provider" },
            { label: "Reports", value: "No data available" },
            { label: "Last Seen", value: "No recent activity" },
          ],
          action: "INVESTIGATE FURTHER",
        });
      }
      setLoading(false);
    }, 1200);
  };

  return (
    <Panel>
      <SectionTitle>IP Reputation Checker</SectionTitle>
      <p style={{ color: COLORS.muted, fontSize: 13, marginBottom: "1rem" }}>
        Try: <code style={{ color: COLORS.accent }}>8.8.8.8</code> (safe) or{" "}
        <code style={{ color: COLORS.red }}>221.181.185.159</code> (malicious)
      </p>
      <div style={{ display: "flex", gap: 8, marginBottom: "1rem" }}>
        <input
          value={ip}
          onChange={e => setIp(e.target.value)}
          onKeyDown={e => e.key === "Enter" && checkIP()}
          placeholder="Enter IP address..."
          style={{
            flex: 1,
            background: COLORS.bg,
            border: `1px solid ${COLORS.border}`,
            borderRadius: 8,
            padding: "0.7rem 1rem",
            color: COLORS.text,
            fontFamily: "'Space Mono', monospace",
            fontSize: 13,
            outline: "none",
          }}
        />
        <button
          onClick={checkIP}
          style={{
            background: COLORS.accent,
            border: "none",
            borderRadius: 8,
            padding: "0.7rem 1.25rem",
            color: "white",
            fontFamily: "'Space Mono', monospace",
            fontSize: 12,
            cursor: "pointer",
            letterSpacing: "0.05em",
          }}
        >
          {loading ? "Scanning..." : "Scan →"}
        </button>
      </div>

      {result && (
        <div style={{
          background: `${result.color}11`,
          border: `1px solid ${result.color}33`,
          borderRadius: 8,
          padding: "1rem",
          animation: "fadeIn 0.3s ease",
        }}>
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "0.75rem" }}>
            <div style={{ fontFamily: "'Space Mono', monospace", fontSize: 16, color: result.color, fontWeight: 700 }}>
              ● {result.status}
            </div>
            <Badge color={result.color}>Risk: {result.risk}</Badge>
          </div>
          {result.details.map((d, i) => (
            <div key={i} style={{ display: "flex", justifyContent: "space-between", padding: "0.3rem 0", borderBottom: `1px solid ${COLORS.border}`, fontSize: 12 }}>
              <span style={{ color: COLORS.muted }}>{d.label}</span>
              <span style={{ color: COLORS.text }}>{d.value}</span>
            </div>
          ))}
          <div style={{ marginTop: "0.75rem", fontFamily: "'Space Mono', monospace", fontSize: 11, color: result.color, letterSpacing: "0.15em" }}>
            RECOMMENDED ACTION: {result.action}
          </div>
        </div>
      )}
    </Panel>
  );
}

// ── PASSWORD STRENGTH ANALYZER ──
function PasswordAnalyzer() {
  const [password, setPassword] = useState("");
  const [show, setShow] = useState(false);

  const analyze = (pwd) => {
    let score = 0;
    const checks = {
      length: pwd.length >= 12,
      uppercase: /[A-Z]/.test(pwd),
      lowercase: /[a-z]/.test(pwd),
      numbers: /[0-9]/.test(pwd),
      symbols: /[^A-Za-z0-9]/.test(pwd),
      longEnough: pwd.length >= 16,
    };
    score = Object.values(checks).filter(Boolean).length;
    const levels = [
      { label: "Very Weak", color: COLORS.red, width: "10%" },
      { label: "Weak", color: "#ff8c42", width: "25%" },
      { label: "Fair", color: COLORS.yellow, width: "50%" },
      { label: "Strong", color: "#7bed9f", width: "75%" },
      { label: "Very Strong", color: COLORS.green, width: "100%" },
      { label: "Excellent", color: COLORS.green, width: "100%" },
    ];
    return { score, checks, level: levels[Math.min(score, 5)] };
  };

  const result = password ? analyze(password) : null;

  return (
    <Panel>
      <SectionTitle>Password Strength Analyzer</SectionTitle>
      <div style={{ position: "relative", marginBottom: "1rem" }}>
        <input
          type={show ? "text" : "password"}
          value={password}
          onChange={e => setPassword(e.target.value)}
          placeholder="Enter password to analyze..."
          style={{
            width: "100%",
            background: COLORS.bg,
            border: `1px solid ${COLORS.border}`,
            borderRadius: 8,
            padding: "0.7rem 3rem 0.7rem 1rem",
            color: COLORS.text,
            fontFamily: "'Space Mono', monospace",
            fontSize: 13,
            outline: "none",
            boxSizing: "border-box",
          }}
        />
        <button
          onClick={() => setShow(!show)}
          style={{ position: "absolute", right: 12, top: "50%", transform: "translateY(-50%)", background: "none", border: "none", color: COLORS.muted, cursor: "pointer", fontSize: 14 }}
        >
          {show ? "🙈" : "👁"}
        </button>
      </div>

      {result && (
        <div>
          <div style={{ display: "flex", justifyContent: "space-between", marginBottom: "0.5rem" }}>
            <span style={{ fontSize: 12, color: COLORS.muted }}>Strength</span>
            <span style={{ fontSize: 12, color: result.level.color, fontWeight: 700 }}>{result.level.label}</span>
          </div>
          <div style={{ background: COLORS.bg, borderRadius: 4, height: 6, marginBottom: "1rem", overflow: "hidden" }}>
            <div style={{
              height: "100%",
              width: result.level.width,
              background: result.level.color,
              borderRadius: 4,
              transition: "width 0.4s ease, background 0.4s ease",
            }} />
          </div>

          <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 6 }}>
            {Object.entries(result.checks).map(([key, passed]) => (
              <div key={key} style={{ display: "flex", alignItems: "center", gap: 6, fontSize: 11 }}>
                <span style={{ color: passed ? COLORS.green : COLORS.red }}>{passed ? "✓" : "✗"}</span>
                <span style={{ color: passed ? COLORS.text : COLORS.muted }}>
                  {key === "length" && "12+ characters"}
                  {key === "uppercase" && "Uppercase letter"}
                  {key === "lowercase" && "Lowercase letter"}
                  {key === "numbers" && "Number included"}
                  {key === "symbols" && "Special character"}
                  {key === "longEnough" && "16+ characters"}
                </span>
              </div>
            ))}
          </div>
        </div>
      )}
    </Panel>
  );
}

// ── PHISHING URL DETECTOR ──
function PhishingDetector() {
  const [url, setUrl] = useState("");
  const [result, setResult] = useState(null);
  const [loading, setLoading] = useState(false);

  const suspiciousPatterns = ["login", "verify", "secure", "account", "update", "confirm", "paypal", "bank", "password", "signin"];
  const safeDomains = ["google.com", "github.com", "microsoft.com", "apple.com", "amazon.com"];

  const checkURL = () => {
    if (!url.trim()) return;
    setLoading(true);
    setResult(null);
    setTimeout(() => {
      const lower = url.toLowerCase();
      const isSafe = safeDomains.some(d => lower.includes(d)) && !lower.includes("@");
      const suspicious = suspiciousPatterns.filter(p => lower.includes(p));
      const hasIP = /\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}/.test(url);
      const hasAt = url.includes("@");
      const tooManySubdomains = (url.match(/\./g) || []).length > 3;

      const flags = [];
      if (suspicious.length > 0) flags.push(`Suspicious keywords: ${suspicious.join(", ")}`);
      if (hasIP) flags.push("IP address used instead of domain name");
      if (hasAt) flags.push("@ symbol in URL (common phishing trick)");
      if (tooManySubdomains) flags.push("Excessive subdomains detected");

      if (isSafe && flags.length === 0) {
        setResult({ status: "LIKELY SAFE", color: COLORS.green, flags: [], verdict: "No phishing indicators detected." });
      } else if (flags.length >= 2 || hasIP || hasAt) {
        setResult({ status: "HIGH RISK", color: COLORS.red, flags, verdict: "Multiple phishing indicators. Do not visit." });
      } else if (flags.length === 1) {
        setResult({ status: "SUSPICIOUS", color: COLORS.yellow, flags, verdict: "Proceed with caution. Verify before clicking." });
      } else {
        setResult({ status: "UNKNOWN", color: COLORS.yellow, flags: ["Unable to fully verify URL"], verdict: "Treat with caution." });
      }
      setLoading(false);
    }, 1000);
  };

  return (
    <Panel>
      <SectionTitle>Phishing URL Detector</SectionTitle>
      <p style={{ color: COLORS.muted, fontSize: 13, marginBottom: "1rem" }}>
        Try: <code style={{ color: COLORS.green }}>github.com</code> or{" "}
        <code style={{ color: COLORS.red }}>paypal-login.verify-account.com</code>
      </p>
      <div style={{ display: "flex", gap: 8, marginBottom: "1rem" }}>
        <input
          value={url}
          onChange={e => setUrl(e.target.value)}
          onKeyDown={e => e.key === "Enter" && checkURL()}
          placeholder="Enter URL to analyze..."
          style={{
            flex: 1,
            background: COLORS.bg,
            border: `1px solid ${COLORS.border}`,
            borderRadius: 8,
            padding: "0.7rem 1rem",
            color: COLORS.text,
            fontFamily: "'Space Mono', monospace",
            fontSize: 13,
            outline: "none",
          }}
        />
        <button
          onClick={checkURL}
          style={{
            background: COLORS.accent,
            border: "none",
            borderRadius: 8,
            padding: "0.7rem 1.25rem",
            color: "white",
            fontFamily: "'Space Mono', monospace",
            fontSize: 12,
            cursor: "pointer",
          }}
        >
          {loading ? "Checking..." : "Check →"}
        </button>
      </div>

      {result && (
        <div style={{
          background: `${result.color}11`,
          border: `1px solid ${result.color}33`,
          borderRadius: 8,
          padding: "1rem",
        }}>
          <div style={{ fontFamily: "'Space Mono', monospace", fontSize: 15, color: result.color, fontWeight: 700, marginBottom: "0.75rem" }}>
            ● {result.status}
          </div>
          {result.flags.length > 0 && (
            <div style={{ marginBottom: "0.75rem" }}>
              {result.flags.map((f, i) => (
                <div key={i} style={{ fontSize: 12, color: COLORS.text, padding: "0.25rem 0", display: "flex", gap: 8 }}>
                  <span style={{ color: COLORS.red }}>⚠</span> {f}
                </div>
              ))}
            </div>
          )}
          <div style={{ fontSize: 12, color: result.color, fontFamily: "'Space Mono', monospace", letterSpacing: "0.05em" }}>
            {result.verdict}
          </div>
        </div>
      )}
    </Panel>
  );
}

// ── THREAT STATS ──
function ThreatStats() {
  const stats = [
    { label: "IPs Blocked Today", value: "1,247", change: "+12%", color: COLORS.red },
    { label: "Phishing URLs Caught", value: "389", change: "+8%", color: COLORS.yellow },
    { label: "Clean Scans", value: "4,821", change: "+3%", color: COLORS.green },
    { label: "Threats Escalated", value: "23", change: "-5%", color: COLORS.accent },
  ];

  const threatTypes = [
    { name: "Malware / C2", pct: 35, color: COLORS.red },
    { name: "Phishing", pct: 28, color: COLORS.yellow },
    { name: "Port Scanning", pct: 20, color: COLORS.accent },
    { name: "Brute Force", pct: 12, color: "#c77dff" },
    { name: "Other", pct: 5, color: COLORS.muted },
  ];

  return (
    <Panel style={{ gridColumn: "1 / -1" }}>
      <SectionTitle>Threat Intelligence Overview</SectionTitle>
      <div style={{ display: "grid", gridTemplateColumns: "repeat(4, 1fr)", gap: "1rem", marginBottom: "1.5rem" }}>
        {stats.map((s, i) => (
          <div key={i} style={{
            background: COLORS.bg,
            border: `1px solid ${COLORS.border}`,
            borderRadius: 8,
            padding: "1rem",
            borderTop: `2px solid ${s.color}`,
          }}>
            <div style={{ fontSize: 11, color: COLORS.muted, letterSpacing: "0.1em", textTransform: "uppercase", marginBottom: "0.5rem" }}>{s.label}</div>
            <div style={{ fontFamily: "'Space Mono', monospace", fontSize: 24, color: s.color, fontWeight: 700 }}>{s.value}</div>
            <div style={{ fontSize: 11, color: s.change.startsWith("+") ? COLORS.green : COLORS.red, marginTop: "0.25rem" }}>{s.change} vs yesterday</div>
          </div>
        ))}
      </div>

      <div>
        <div style={{ fontSize: 11, color: COLORS.muted, letterSpacing: "0.15em", textTransform: "uppercase", marginBottom: "0.75rem" }}>Threat Distribution</div>
        {threatTypes.map((t, i) => (
          <div key={i} style={{ marginBottom: "0.6rem" }}>
            <div style={{ display: "flex", justifyContent: "space-between", fontSize: 12, marginBottom: "0.3rem" }}>
              <span style={{ color: COLORS.text }}>{t.name}</span>
              <span style={{ color: t.color, fontFamily: "'Space Mono', monospace" }}>{t.pct}%</span>
            </div>
            <div style={{ background: COLORS.bg, borderRadius: 4, height: 4, overflow: "hidden" }}>
              <div style={{
                height: "100%",
                width: `${t.pct}%`,
                background: t.color,
                borderRadius: 4,
                transition: "width 1s ease",
              }} />
            </div>
          </div>
        ))}
      </div>
    </Panel>
  );
}

// ── LIVE FEED ──
function LiveFeed() {
  const events = [
    { time: "14:32:01", type: "BLOCKED", ip: "221.181.185.159", threat: "C2 Server", color: COLORS.red },
    { time: "14:31:47", type: "ALLOWED", ip: "8.8.8.8", threat: "Google DNS", color: COLORS.green },
    { time: "14:31:22", type: "ALERT", ip: "185.220.101.45", threat: "Tor Exit Node", color: COLORS.yellow },
    { time: "14:30:58", type: "BLOCKED", ip: "194.165.16.11", threat: "Port Scanner", color: COLORS.red },
    { time: "14:30:33", type: "ALLOWED", ip: "1.1.1.1", threat: "Cloudflare DNS", color: COLORS.green },
    { time: "14:30:11", type: "ALERT", ip: "45.142.212.100", threat: "Brute Force", color: COLORS.yellow },
  ];

  return (
    <Panel style={{ gridColumn: "1 / -1" }}>
      <SectionTitle>Live Event Feed</SectionTitle>
      <div style={{ fontFamily: "'Space Mono', monospace", fontSize: 11 }}>
        {events.map((e, i) => (
          <div key={i} style={{
            display: "grid",
            gridTemplateColumns: "80px 80px 160px 1fr",
            gap: "1rem",
            padding: "0.6rem 0",
            borderBottom: `1px solid ${COLORS.border}`,
            alignItems: "center",
          }}>
            <span style={{ color: COLORS.muted }}>{e.time}</span>
            <Badge color={e.color}>{e.type}</Badge>
            <span style={{ color: COLORS.text }}>{e.ip}</span>
            <span style={{ color: COLORS.muted }}>{e.threat}</span>
          </div>
        ))}
      </div>
    </Panel>
  );
}

// ── MAIN APP ──
export default function SecurityDashboard() {
  return (
    <div style={{
      minHeight: "100vh",
      background: COLORS.bg,
      color: COLORS.text,
      fontFamily: "'DM Sans', sans-serif",
      padding: "2rem",
    }}>
      <style>{`
        @import url('https://fonts.googleapis.com/css2?family=Space+Mono:wght@400;700&family=DM+Sans:wght@300;400;500&display=swap');
        * { box-sizing: border-box; margin: 0; padding: 0; }
        input::placeholder { color: #4a5580; }
        @keyframes fadeIn { from { opacity: 0; transform: translateY(8px); } to { opacity: 1; transform: translateY(0); } }
        ::-webkit-scrollbar { width: 4px; } 
        ::-webkit-scrollbar-track { background: #0a0e1a; }
        ::-webkit-scrollbar-thumb { background: #1a2540; border-radius: 2px; }
      `}</style>

      {/* Header */}
      <div style={{ marginBottom: "2rem", borderBottom: `1px solid ${COLORS.border}`, paddingBottom: "1.5rem" }}>
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start" }}>
          <div>
            <div style={{ fontFamily: "'Space Mono', monospace", fontSize: 10, letterSpacing: "0.3em", color: COLORS.accent, textTransform: "uppercase", marginBottom: "0.5rem" }}>
              ● SYSTEM ONLINE
            </div>
            <h1 style={{ fontFamily: "'Space Mono', monospace", fontSize: 22, fontWeight: 700, color: COLORS.text, letterSpacing: "-0.02em" }}>
              Security Operations Dashboard
            </h1>
            <p style={{ color: COLORS.muted, fontSize: 13, marginTop: "0.25rem" }}>
              Built by Ivie Wilson · Cybersecurity Portfolio Project
            </p>
          </div>
          <div style={{ textAlign: "right" }}>
            <div style={{ fontFamily: "'Space Mono', monospace", fontSize: 11, color: COLORS.muted }}>
              {new Date().toLocaleDateString("en-GB", { weekday: "long", year: "numeric", month: "long", day: "numeric" })}
            </div>
            <Badge color={COLORS.green}>All Systems Operational</Badge>
          </div>
        </div>
      </div>

      {/* Stats Row */}
      <div style={{ marginBottom: "1.5rem" }}>
        <ThreatStats />
      </div>

      {/* Tools Grid */}
      <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: "1.5rem", marginBottom: "1.5rem" }}>
        <IPChecker />
        <PasswordAnalyzer />
      </div>

      <div style={{ marginBottom: "1.5rem" }}>
        <PhishingDetector />
      </div>

      <LiveFeed />

      {/* Footer */}
      <div style={{ marginTop: "2rem", paddingTop: "1rem", borderTop: `1px solid ${COLORS.border}`, display: "flex", justifyContent: "space-between", fontSize: 11, color: COLORS.muted, fontFamily: "'Space Mono', monospace" }}>
        <span>IVIE WILSON · SECURITY DASHBOARD v1.0</span>
        <span>github.com/iviewilson</span>
      </div>
    </div>
  );
}
