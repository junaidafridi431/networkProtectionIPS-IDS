# 🛡️ SecureNet Pro — Backend

**Final Year Project — Network Security Dashboard**  
Node.js + Express + SQLite

---

## ⚡ Quick Start

```bash
# 1. Install dependencies
npm install

# 2. Start server
node server.js

# Development mode (auto-restart)
npm run dev
```

Server runs on **http://localhost:5000**

---

## 🗂️ Project Structure

```
securenet-backend/
├── server.js           ← Main entry point
├── database.js         ← SQLite setup + seed data
├── package.json
├── middleware/
│   └── auth.js         ← JWT verification
└── routes/
    ├── auth.js         ← Login / Logout
    ├── users.js        ← User Management
    ├── firewall.js     ← Firewall Rules
    ├── alerts.js       ← Security Alerts
    ├── logs.js         ← Packet Logs
    ├── blacklist.js    ← IPS Blacklist + Config
    └── stats.js        ← Dashboard Stats
```

---

## 🔐 Authentication

Sab routes (except login) ke liye `Authorization` header bhejni hoti hai:

```
Authorization: Bearer <your_jwt_token>
```

### Default Credentials

| Username | Password    | Role              |
|----------|-------------|-------------------|
| admin    | admin123    | Administrator     |
| analyst  | analyst123  | Security Analyst  |
| viewer   | view123     | Viewer            |

---

## 📡 API Reference

### AUTH

| Method | Endpoint          | Description        |
|--------|-------------------|--------------------|
| POST   | /api/auth/login   | Login → get token  |
| GET    | /api/auth/me      | Apna profile dekho |
| POST   | /api/auth/logout  | Logout confirm     |

**Login Example:**
```json
POST /api/auth/login
{ "username": "admin", "password": "admin123" }

Response:
{ "token": "eyJ...", "user": { "id": 1, "username": "admin", "role": "Administrator" } }
```

---

### STATS (Dashboard)

| Method | Endpoint    | Description               |
|--------|-------------|---------------------------|
| GET    | /api/stats  | Dashboard summary + charts |

---

### FIREWALL RULES

| Method | Endpoint             | Access        | Description          |
|--------|----------------------|---------------|----------------------|
| GET    | /api/firewall        | All           | Sari rules           |
| POST   | /api/firewall        | Analyst+Admin | Rule add karo        |
| DELETE | /api/firewall/:id    | Analyst+Admin | Rule delete karo     |
| DELETE | /api/firewall        | Admin only    | Sab rules saaf karo  |
| POST   | /api/firewall/check  | All           | Packet check karo    |

**Add Rule Example:**
```json
POST /api/firewall
{ "src": "192.168.1.100", "dst": "0.0.0.0/0", "proto": "TCP", "port": 80, "action": "BLOCK" }
```

---

### ALERTS

| Method | Endpoint      | Access        | Description         |
|--------|---------------|---------------|---------------------|
| GET    | /api/alerts   | All           | Sab alerts          |
| POST   | /api/alerts   | Analyst+Admin | Alert add karo      |
| DELETE | /api/alerts   | Analyst+Admin | Sab alerts clear    |

**Add Alert Example:**
```json
POST /api/alerts
{ "src": "45.22.1.100", "geo": "China 🇨🇳", "type": "Port Scan", "severity": "High", "detail": "Multiple port scan detected" }
```

---

### PACKET LOGS

| Method | Endpoint          | Access        | Description      |
|--------|-------------------|---------------|------------------|
| GET    | /api/logs         | All           | Sab logs         |
| POST   | /api/logs         | Analyst+Admin | Log add karo     |
| DELETE | /api/logs         | Analyst+Admin | Sab logs clear   |
| GET    | /api/logs/export  | All           | CSV download     |

---

### BLACKLIST (IPS)

| Method | Endpoint               | Access        | Description          |
|--------|------------------------|---------------|----------------------|
| GET    | /api/blacklist         | All           | Blocked IPs          |
| POST   | /api/blacklist         | Analyst+Admin | IP block karo        |
| DELETE | /api/blacklist/:id     | Analyst+Admin | ID se unblock        |
| DELETE | /api/blacklist/ip/:ip  | Analyst+Admin | IP se unblock        |
| GET    | /api/blacklist/config  | All           | IPS config dekho     |
| PUT    | /api/blacklist/config  | Analyst+Admin | IPS config update    |

**Block IP Example:**
```json
POST /api/blacklist
{ "ip": "185.22.1.100", "geo": "Russia 🇷🇺", "reason": "DoS Attack" }
```

---

### USER MANAGEMENT (Admin Only)

| Method | Endpoint                   | Description            |
|--------|----------------------------|------------------------|
| GET    | /api/users                 | Sab users              |
| POST   | /api/users                 | User add karo          |
| PATCH  | /api/users/:id/toggle      | Enable/Disable user    |
| DELETE | /api/users/:id             | User delete karo       |
| PATCH  | /api/users/:id/password    | Password change        |

---

## 🔗 Frontend Integration

Apne `index.html` mein ye changes karo:

1. **Login** ke waqt token save karo:
```javascript
const res = await fetch('http://localhost:5000/api/auth/login', {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({ username, password })
});
const data = await res.json();
sessionStorage.setItem('token', data.token);
```

2. **Har API call** mein token bhejo:
```javascript
const headers = {
  'Content-Type': 'application/json',
  'Authorization': 'Bearer ' + sessionStorage.getItem('token')
};
```

---

## 🛢️ Database

SQLite file: `securenet.db` (automatically banti hai)

**Tables:** users, firewall_rules, alerts, packet_logs, blacklist, ips_config

---

## 📦 Dependencies

| Package        | Use                    |
|----------------|------------------------|
| express        | Web framework          |
| better-sqlite3 | SQLite database        |
| bcryptjs       | Password hashing       |
| jsonwebtoken   | JWT auth tokens        |
| cors           | Frontend se connect    |
| nodemon        | Dev auto-restart       |
