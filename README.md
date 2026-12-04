# Bestdeals

Price comparison for monitors sold in Singapore. Shows the cheapest price per model, filters by screen type, HDR and warranty, compares up to 4 products side by side, and collects buyer reviews. Built so new product categories can be added later.

- `src/main.cpp` is a C++17 REST API (cpp-httplib, nlohmann/json, SQLite3, OpenSSL).
- `public/index.html` is a standalone front end demo (HTML, CSS, vanilla JS). It runs on browser storage and does not call the API yet.

## Run
Needs: a C++17 compiler, CMake 3.16+, OpenSSL and SQLite3 dev packages (Ubuntu: `sudo apt install cmake libssl-dev libsqlite3-dev`).
```
cmake -S . -B build && cmake --build build -j
./build/bestdeals            # http://127.0.0.1:8080 (env: PORT, HOST, BESTDEALS_DB)
```

## Demo accounts (seeded on first run)
| Role | Email | Password |
|---|---|---|
| Customer | customer@demo.sg | Cust0mer!26 |
| Moderator | moderator@demo.sg | Mod3rate!26 |
| Admin | admin@demo.sg | Adm1n!26pw |
| Owner | owner@demo.sg | 0wner!26key |

Change these before any real deployment. Prices and reviews are sample data.

## API (send `Authorization: Bearer <token>` where a role is listed)
| Endpoint | Role |
|---|---|
| POST /api/register, /api/login, /api/logout, /api/verify | public / customer |
| GET /api/me | customer |
| GET /api/products?panel=&hdr=&res=&q=&min_warranty=&max_price=&sort= | public |
| GET /api/products/:id | public |
| GET /api/compare?ids=1,2,3 (2 to 4, same category) | public |
| POST /api/products/:id/reviews, POST /api/reviews/:id/report | verified customer |
| GET /api/moderation/reports, POST /api/reviews/:id/moderate, POST /api/users/:id/suspend | moderator and up |
| PUT /api/offers/:id | admin and up |
| POST /api/users, PUT /api/users/:id/role, GET /api/audit | owner |

## Security notes
Passwords: salted PBKDF2-HMAC-SHA256 (210,000 iterations). Session tokens: 256-bit random, stored only as SHA-256 hashes, expire after 7 days. Login attempts are throttled. All SQL uses bound parameters. Roles are checked on the server for every protected route and staff actions are written to an audit log.

## Not built yet
Sending real email (verification codes are printed to the server log), automatic price collection from stores, receipt checking for the verified-buyer badge, password reset and saved monitors in the API, category management in the API, wiring the front end to the API, HTTPS (put it behind a reverse proxy), automated tests.
