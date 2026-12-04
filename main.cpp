// Bestdeals API: price comparison backend for monitors (C++17).
// Libraries: cpp-httplib (HTTP), nlohmann/json, SQLite3, OpenSSL (see CMakeLists.txt).
#include <httplib.h>
#include <nlohmann/json.hpp>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/sha.h>
#include <sqlite3.h>

#include <cstdlib>
#include <ctime>
#include <iostream>
#include <map>
#include <mutex>
#include <regex>
#include <sstream>

using json = nlohmann::json;
using httplib::Request;
using httplib::Response;
using std::string;
using std::to_string;

// ---------- Database ----------
static sqlite3* db = nullptr;
static std::mutex db_mutex;
static thread_local long long last_insert = 0;

// Runs one SQL statement. All parameters are bound as text (SQLite converts them to the column type).
json q(const string& sql, const std::vector<string>& args = {}) {
  std::lock_guard<std::mutex> lock(db_mutex);
  sqlite3_stmt* st = nullptr;
  if (sqlite3_prepare_v2(db, sql.c_str(), -1, &st, nullptr) != SQLITE_OK) throw std::runtime_error(sqlite3_errmsg(db));
  for (size_t i = 0; i < args.size(); i++) sqlite3_bind_text(st, (int)i + 1, args[i].c_str(), -1, SQLITE_TRANSIENT);
  json rows = json::array();
  int rc;
  while ((rc = sqlite3_step(st)) == SQLITE_ROW) {
    json row;
    for (int c = 0; c < sqlite3_column_count(st); c++) {
      const char* name = sqlite3_column_name(st, c);
      switch (sqlite3_column_type(st, c)) {
        case SQLITE_INTEGER: row[name] = (long long)sqlite3_column_int64(st, c); break;
        case SQLITE_FLOAT: row[name] = sqlite3_column_double(st, c); break;
        case SQLITE_NULL: row[name] = nullptr; break;
        default: row[name] = string((const char*)sqlite3_column_text(st, c));
      }
    }
    rows.push_back(row);
  }
  string msg = sqlite3_errmsg(db);
  last_insert = sqlite3_last_insert_rowid(db);
  sqlite3_finalize(st);
  if (rc != SQLITE_DONE) throw std::runtime_error(msg);
  return rows;
}

const char* SCHEMA = R"(
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, name TEXT, email TEXT UNIQUE, pw TEXT, role TEXT, verified INTEGER, banned INTEGER, vcode TEXT);
CREATE TABLE IF NOT EXISTS sessions(th TEXT PRIMARY KEY, uid INTEGER, exp INTEGER);
CREATE TABLE IF NOT EXISTS products(id INTEGER PRIMARY KEY, category TEXT, name TEXT, size INTEGER, res TEXT, panel TEXT, hz INTEGER, hdr TEXT, nits INTEGER);
CREATE TABLE IF NOT EXISTS offers(id INTEGER PRIMARY KEY, pid INTEGER, store TEXT, price INTEGER, warranty INTEGER, stock INTEGER);
CREATE TABLE IF NOT EXISTS reviews(id INTEGER PRIMARY KEY, pid INTEGER, uid INTEGER, rating INTEGER, body TEXT, verified INTEGER, status TEXT, reported TEXT);
CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY, ts INTEGER, uid INTEGER, action TEXT);
)";

// ---------- Security helpers ----------
string hex(const unsigned char* d, size_t n) {
  static const char* h = "0123456789abcdef";
  string s;
  for (size_t i = 0; i < n; i++) { s += h[d[i] >> 4]; s += h[d[i] & 15]; }
  return s;
}
string random_hex(size_t bytes) {
  std::vector<unsigned char> b(bytes);
  RAND_bytes(b.data(), (int)bytes);
  return hex(b.data(), bytes);
}
// Password storage: salted PBKDF2-HMAC-SHA256, "salt$hash".
string hash_pw(const string& pw, string salt = "") {
  if (salt.empty()) salt = random_hex(16);
  unsigned char out[32];
  PKCS5_PBKDF2_HMAC(pw.c_str(), (int)pw.size(), (const unsigned char*)salt.data(), (int)salt.size(), 210000, EVP_sha256(), 32, out);
  return salt + "$" + hex(out, 32);
}
bool check_pw(const string& pw, const string& stored) {
  auto p = stored.find('$');
  if (p == string::npos) return false;
  string again = hash_pw(pw, stored.substr(0, p));
  return again.size() == stored.size() && CRYPTO_memcmp(again.data(), stored.data(), again.size()) == 0;
}
string sha(const string& s) {
  unsigned char d[32];
  SHA256((const unsigned char*)s.data(), s.size(), d);
  return hex(d, 32);
}
string six_digit_code() {
  uint32_t x;
  RAND_bytes((unsigned char*)&x, 4);
  return to_string(100000 + x % 900000);
}

// ---------- Small utilities ----------
string lower(string s) { for (auto& c : s) c = (char)tolower(c); return s; }
string s(const json& j) { return j.is_string() ? j.get<string>() : j.dump(); }
std::vector<string> split(const string& str) {
  std::vector<string> v; std::stringstream ss(str); string t;
  while (std::getline(ss, t, ',')) if (!t.empty()) v.push_back(t);
  return v;
}
json body(const Request& r) { json b = json::parse(r.body, nullptr, false); return b.is_object() ? b : json::object(); }
string str(const json& b, const char* k) { return b.contains(k) && b[k].is_string() ? b[k].get<string>() : ""; }
void fail(Response& res, int code, const string& msg) { res.status = code; res.set_content(json{{"error", msg}}.dump(), "application/json"); }
void ok(Response& res, const json& j, int code = 200) { res.status = code; res.set_content(j.dump(), "application/json"); }

// ---------- Authentication and roles ----------
const std::map<string, int> RANK = {{"customer", 1}, {"moderator", 2}, {"admin", 3}, {"owner", 4}};
static std::map<string, std::pair<int, time_t>> login_fails;
static std::mutex fails_mutex;

json current_user(const Request& req) {
  string h = req.get_header_value("Authorization");
  if (h.rfind("Bearer ", 0) != 0) return nullptr;
  json r = q("SELECT u.id,u.name,u.email,u.role,u.verified,u.banned FROM sessions s JOIN users u ON u.id=s.uid WHERE s.th=? AND s.exp>CAST(? AS INTEGER)",
             {sha(h.substr(7)), to_string(time(nullptr))});
  if (r.empty() || r[0]["banned"] == 1) return nullptr;
  return r[0];
}
// Returns true if the caller is signed in and has at least `min_rank`; otherwise writes the error response.
bool need(const Request& req, Response& res, int min_rank, json& u) {
  u = current_user(req);
  if (u.is_null()) { fail(res, 401, "Sign in required"); return false; }
  if (RANK.at(u["role"].get<string>()) < min_rank) { fail(res, 403, "Your role can't do this"); return false; }
  return true;
}
void audit(const json& u, const string& what) {
  q("INSERT INTO audit(ts,uid,action) VALUES(?,?,?)", {to_string(time(nullptr)), to_string(u["id"].get<long long>()), what});
}

// ---------- Demo data ----------
void seed() {
  if (!q("SELECT 1 FROM users LIMIT 1").empty()) return;
  const char* users[][4] = {{"Alex", "customer@demo.sg", "Cust0mer!26", "customer"},
                            {"Mei", "moderator@demo.sg", "Mod3rate!26", "moderator"},
                            {"Dan", "admin@demo.sg", "Adm1n!26pw", "admin"},
                            {"Owner", "owner@demo.sg", "0wner!26key", "owner"}};
  for (auto& u : users)
    q("INSERT INTO users(name,email,pw,role,verified,banned) VALUES(?,?,?,?,1,0)", {u[0], u[1], hash_pw(u[2]), u[3]});
  // name, size, resolution, panel, Hz, HDR, nits, offers[store, price, warranty years, in stock]
  json prods = json::array({
    {"Dell 27 4K USB-C", 27, "4K", "IPS", 100, "HDR400", 400, {{"Gain City", 389, 3, 1}, {"Courts", 409, 3, 1}, {"Dell Store", 449, 3, 1}}},
    {"LG UltraGear 27 QHD", 27, "QHD", "IPS", 165, "HDR400", 400, {{"Courts", 349, 3, 1}, {"Gain City", 359, 2, 1}, {"Challenger", 369, 1, 1}}},
    {"Samsung Odyssey 27 QHD", 27, "QHD", "VA", 144, "HDR10", 350, {{"Samsung Store", 319, 1, 1}, {"Courts", 335, 1, 1}, {"Gain City", 309, 2, 0}}},
    {"ASUS ProArt 24 FHD", 24, "FHD", "IPS", 75, "SDR", 300, {{"Challenger", 189, 3, 1}, {"Gain City", 199, 3, 1}}},
    {"Gigabyte 32 4K", 32, "4K", "IPS", 144, "HDR400", 400, {{"Gain City", 599, 3, 1}, {"Courts", 629, 3, 1}, {"Challenger", 615, 1, 1}}},
    {"MSI Optix 24 FHD", 24, "FHD", "VA", 165, "SDR", 250, {{"Challenger", 159, 1, 1}, {"Courts", 169, 1, 1}}},
    {"Philips 34 Ultrawide", 34, "UWQHD", "VA", 100, "HDR10", 300, {{"Courts", 429, 2, 1}, {"Gain City", 449, 3, 1}}},
    {"Alienware 27 OLED QHD", 27, "QHD", "OLED", 240, "HDR600", 450, {{"Dell Store", 1099, 3, 1}, {"Gain City", 1139, 3, 1}}}});
  for (auto& p : prods) {
    q("INSERT INTO products(category,name,size,res,panel,hz,hdr,nits) VALUES('Monitors',?,?,?,?,?,?,?)",
      {s(p[0]), s(p[1]), s(p[2]), s(p[3]), s(p[4]), s(p[5]), s(p[6])});
    long long id = last_insert;
    for (auto& o : p[7])
      q("INSERT INTO offers(pid,store,price,warranty,stock) VALUES(?,?,?,?,?)", {to_string(id), s(o[0]), s(o[1]), s(o[2]), s(o[3])});
  }
  q("INSERT INTO reviews(pid,uid,rating,body,verified,status,reported) VALUES(1,1,5,?,1,'ok','')", {"Text is sharp and USB-C charging means one cable to my laptop. Used for 4 months."});
  q("INSERT INTO reviews(pid,uid,rating,body,verified,status,reported) VALUES(2,1,4,?,1,'ok','')", {"Very smooth for gaming. Bought at Courts, no issues in 6 months."});
}

const string STATS =
    "(SELECT MIN(price) FROM offers o WHERE o.pid=p.id AND o.stock=1) AS cheapest,"
    "(SELECT ROUND(AVG(rating),1) FROM reviews r WHERE r.pid=p.id AND r.status='ok') AS rating,"
    "(SELECT COUNT(*) FROM reviews r WHERE r.pid=p.id AND r.status='ok') AS reviews";

int main() {
  const char* path = std::getenv("BESTDEALS_DB");
  if (sqlite3_open(path ? path : "bestdeals.db", &db) != SQLITE_OK) { std::cerr << "Cannot open database\n"; return 1; }
  sqlite3_exec(db, "PRAGMA journal_mode=WAL;", nullptr, nullptr, nullptr);
  sqlite3_exec(db, SCHEMA, nullptr, nullptr, nullptr);
  seed();

  httplib::Server svr;
  svr.set_payload_max_length(1 << 16);
  svr.set_default_headers({{"X-Content-Type-Options", "nosniff"}, {"Referrer-Policy", "no-referrer"}});
  svr.set_exception_handler([](const Request&, Response& res, std::exception_ptr) { fail(res, 400, "Bad request"); });

  // ----- Accounts -----
  svr.Post("/api/register", [](const Request& req, Response& res) {
    json b = body(req);
    string name = str(b, "name"), email = lower(str(b, "email")), pw = str(b, "password");
    if (name.empty() || name.size() > 30 || !std::regex_match(email, std::regex(R"(\S+@\S+\.\S+)")) || pw.size() < 8)
      return fail(res, 400, "A name, a valid email and a password of 8+ characters are required");
    if (!q("SELECT 1 FROM users WHERE email=?", {email}).empty()) return fail(res, 409, "That email is already registered");
    string code = six_digit_code();
    q("INSERT INTO users(name,email,pw,role,verified,banned,vcode) VALUES(?,?,?,'customer',0,0,?)", {name, email, hash_pw(pw), code});
    // No mail server in this project: the code is printed to the server log. Swap in an email service for production.
    std::cout << "[dev] verification code for " << email << ": " << code << std::endl;
    ok(res, {{"message", "Account created. Enter the code we emailed you at /api/verify."}}, 201);
  });

  svr.Post("/api/login", [](const Request& req, Response& res) {
    json b = body(req);
    string email = lower(str(b, "email")), pw = str(b, "password");
    {
      std::lock_guard<std::mutex> lock(fails_mutex);
      auto& f = login_fails[email];
      if (time(nullptr) - f.second >= 300) f.first = 0;
      if (f.first >= 5) return fail(res, 429, "Too many attempts. Try again in a few minutes.");
    }
    json r = q("SELECT id,pw,banned FROM users WHERE email=?", {email});
    if (r.empty() || !check_pw(pw, r[0]["pw"].get<string>())) {
      std::lock_guard<std::mutex> lock(fails_mutex);
      auto& f = login_fails[email];
      f.first++; f.second = time(nullptr);
      return fail(res, 401, "Email or password is incorrect");
    }
    if (r[0]["banned"] == 1) return fail(res, 403, "This account is suspended");
    { std::lock_guard<std::mutex> lock(fails_mutex); login_fails.erase(email); }
    string token = random_hex(32);
    q("INSERT INTO sessions(th,uid,exp) VALUES(?,?,?)", {sha(token), to_string(r[0]["id"].get<long long>()), to_string(time(nullptr) + 7 * 86400)});
    ok(res, {{"token", token}});
  });

  svr.Post("/api/logout", [](const Request& req, Response& res) {
    string h = req.get_header_value("Authorization");
    if (h.rfind("Bearer ", 0) == 0) q("DELETE FROM sessions WHERE th=?", {sha(h.substr(7))});
    ok(res, {{"ok", true}});
  });

  svr.Get("/api/me", [](const Request& req, Response& res) {
    json u; if (!need(req, res, 1, u)) return;
    ok(res, u);
  });

  svr.Post("/api/verify", [](const Request& req, Response& res) {
    json u; if (!need(req, res, 1, u)) return;
    string id = to_string(u["id"].get<long long>());
    json r = q("SELECT vcode FROM users WHERE id=?", {id});
    if (r[0]["vcode"].is_null() || r[0]["vcode"].get<string>() != str(body(req), "code")) return fail(res, 400, "Incorrect code");
    q("UPDATE users SET verified=1,vcode=NULL WHERE id=?", {id});
    ok(res, {{"verified", true}});
  });

  // ----- Catalogue -----
  svr.Get("/api/products", [](const Request& req, Response& res) {
    string sql = "SELECT * FROM (SELECT p.*," + STATS + " FROM products p WHERE 1=1";
    std::vector<string> a;
    auto in_list = [&](const char* param, const char* col) {
      auto v = split(req.get_param_value(param));
      if (v.empty()) return;
      sql += string(" AND p.") + col + " IN (";
      for (size_t i = 0; i < v.size(); i++) { sql += i ? ",?" : "?"; a.push_back(v[i]); }
      sql += ")";
    };
    in_list("panel", "panel"); in_list("hdr", "hdr"); in_list("res", "res"); in_list("category", "category");
    if (req.has_param("q")) { sql += " AND p.name LIKE ?"; a.push_back("%" + req.get_param_value("q") + "%"); }
    if (req.has_param("min_warranty")) {
      sql += " AND EXISTS(SELECT 1 FROM offers o WHERE o.pid=p.id AND o.stock=1 AND o.warranty>=CAST(? AS INTEGER))";
      a.push_back(req.get_param_value("min_warranty"));
    }
    sql += ")";
    if (req.has_param("max_price")) { sql += " WHERE cheapest<=CAST(? AS INTEGER)"; a.push_back(req.get_param_value("max_price")); }
    string sort = req.get_param_value("sort");
    sql += sort == "rating" ? " ORDER BY rating DESC" : sort == "price_desc" ? " ORDER BY cheapest DESC" : " ORDER BY cheapest ASC";
    ok(res, q(sql, a));
  });

  svr.Get(R"(/api/products/(\d+))", [](const Request& req, Response& res) {
    string id = req.matches[1];
    json p = q("SELECT p.*," + STATS + " FROM products p WHERE p.id=?", {id});
    if (p.empty()) return fail(res, 404, "Product not found");
    json out = p[0];
    out["offers"] = q("SELECT id,store,price,warranty,stock FROM offers WHERE pid=? ORDER BY stock DESC, price", {id});
    out["reviews"] = q("SELECT r.id,u.name,r.rating,r.body,r.verified FROM reviews r JOIN users u ON u.id=r.uid WHERE r.pid=? AND r.status='ok' ORDER BY r.id DESC", {id});
    ok(res, out);
  });

  // Compare 2 to 4 products from the same category and list which fields differ.
  svr.Get("/api/compare", [](const Request& req, Response& res) {
    auto ids = split(req.get_param_value("ids"));
    if (ids.size() < 2 || ids.size() > 4) return fail(res, 400, "Choose 2 to 4 products to compare");
    string marks;
    for (size_t i = 0; i < ids.size(); i++) marks += i ? ",?" : "?";
    json ps = q("SELECT p.*," + STATS + " FROM products p WHERE p.id IN (" + marks + ")", ids);
    if (ps.size() != ids.size()) return fail(res, 404, "Unknown or repeated product");
    for (auto& p : ps) if (p["category"] != ps[0]["category"]) return fail(res, 400, "Products must be in the same category");
    json diff = json::array();
    for (auto f : {"size", "res", "panel", "hz", "hdr", "nits", "cheapest", "rating"})
      for (auto& p : ps) if (p[f] != ps[0][f]) { diff.push_back(f); break; }
    ok(res, {{"products", ps}, {"differences", diff}});
  });

  // ----- Reviews and moderation -----
  svr.Post(R"(/api/products/(\d+)/reviews)", [](const Request& req, Response& res) {
    json u; if (!need(req, res, 1, u)) return;
    if (u["verified"] != 1) return fail(res, 403, "Verify your email before posting reviews");
    json b = body(req);
    string pid = req.matches[1], text = str(b, "body");
    int rating = b.value("rating", 0);
    if (rating < 1 || rating > 5 || text.size() < 10 || text.size() > 2000) return fail(res, 400, "A rating of 1-5 and a review of 10-2000 characters are required");
    if (q("SELECT 1 FROM products WHERE id=?", {pid}).empty()) return fail(res, 404, "Product not found");
    q("INSERT INTO reviews(pid,uid,rating,body,verified,status,reported) VALUES(?,?,?,?,?,'ok','')",
      {pid, to_string(u["id"].get<long long>()), to_string(rating), text, b.value("receipt_provided", false) ? "1" : "0"});
    ok(res, {{"id", last_insert}}, 201);
  });

  svr.Post(R"(/api/reviews/(\d+)/report)", [](const Request& req, Response& res) {
    json u; if (!need(req, res, 1, u)) return;
    string reason = str(body(req), "reason").substr(0, 200);
    q("UPDATE reviews SET reported=? WHERE id=? AND status='ok'", {"Reported by " + u["name"].get<string>() + ": " + reason, string(req.matches[1])});
    ok(res, {{"reported", true}});
  });

  svr.Get("/api/moderation/reports", [](const Request& req, Response& res) {
    json u; if (!need(req, res, 2, u)) return;
    ok(res, q("SELECT r.id,r.pid,r.rating,r.body,r.reported,u.name FROM reviews r JOIN users u ON u.id=r.uid WHERE r.reported!='' AND r.status='ok'"));
  });

  svr.Post(R"(/api/reviews/(\d+)/moderate)", [](const Request& req, Response& res) {
    json u; if (!need(req, res, 2, u)) return;
    string id = req.matches[1], action = str(body(req), "action");
    if (action == "keep") q("UPDATE reviews SET reported='' WHERE id=?", {id});
    else if (action == "remove") q("UPDATE reviews SET status='removed' WHERE id=?", {id});
    else return fail(res, 400, "Action must be keep or remove");
    audit(u, action + " review " + id);
    ok(res, {{"id", id}, {"action", action}});
  });

  // ----- Admin: prices -----
  svr.Put(R"(/api/offers/(\d+))", [](const Request& req, Response& res) {
    json u; if (!need(req, res, 3, u)) return;
    json b = body(req);
    int price = b.value("price", 0), stock = b.value("stock", 1);
    if (price <= 0 || (stock != 0 && stock != 1)) return fail(res, 400, "A price above 0 and stock of 0 or 1 are required");
    string id = req.matches[1];
    q("UPDATE offers SET price=?,stock=? WHERE id=?", {to_string(price), to_string(stock), id});
    audit(u, "set offer " + id + " to S$" + to_string(price) + (stock ? "" : " (out of stock)"));
    ok(res, {{"id", id}, {"price", price}, {"stock", stock}});
  });

  // ----- Owner and staff: users -----
  svr.Post("/api/users", [](const Request& req, Response& res) {
    json u; if (!need(req, res, 4, u)) return;
    json b = body(req);
    string name = str(b, "name"), email = lower(str(b, "email")), pw = str(b, "password"), role = str(b, "role");
    if (name.empty() || !std::regex_match(email, std::regex(R"(\S+@\S+\.\S+)")) || pw.size() < 8 || (role != "moderator" && role != "admin"))
      return fail(res, 400, "Name, valid email, 8+ character password and a role of moderator or admin are required");
    if (!q("SELECT 1 FROM users WHERE email=?", {email}).empty()) return fail(res, 409, "That email is already registered");
    q("INSERT INTO users(name,email,pw,role,verified,banned) VALUES(?,?,?,?,1,0)", {name, email, hash_pw(pw), role});
    audit(u, "created " + role + " account for " + name);
    ok(res, {{"id", last_insert}}, 201);
  });

  svr.Put(R"(/api/users/(\d+)/role)", [](const Request& req, Response& res) {
    json u; if (!need(req, res, 4, u)) return;
    string id = req.matches[1], role = str(body(req), "role");
    if (role != "customer" && role != "moderator" && role != "admin") return fail(res, 400, "Role must be customer, moderator or admin");
    json t = q("SELECT role FROM users WHERE id=?", {id});
    if (t.empty()) return fail(res, 404, "No such user");
    if (t[0]["role"] == "owner") return fail(res, 403, "The owner role can't be changed");
    q("UPDATE users SET role=? WHERE id=?", {role, id});
    audit(u, "set user " + id + " to " + role);
    ok(res, {{"id", id}, {"role", role}});
  });

  svr.Post(R"(/api/users/(\d+)/suspend)", [](const Request& req, Response& res) {
    json u; if (!need(req, res, 2, u)) return;
    string id = req.matches[1];
    bool suspend = body(req).value("suspended", true);
    json t = q("SELECT role FROM users WHERE id=?", {id});
    if (t.empty() || t[0]["role"] != "customer") return fail(res, 403, "Only customer accounts can be suspended here");
    q("UPDATE users SET banned=? WHERE id=?", {suspend ? "1" : "0", id});
    if (suspend) q("DELETE FROM sessions WHERE uid=?", {id});
    audit(u, string(suspend ? "suspended" : "restored") + " user " + id);
    ok(res, {{"id", id}, {"suspended", suspend}});
  });

  svr.Get("/api/audit", [](const Request& req, Response& res) {
    json u; if (!need(req, res, 4, u)) return;
    ok(res, q("SELECT a.ts,u.name,a.action FROM audit a JOIN users u ON u.id=a.uid ORDER BY a.id DESC LIMIT 100"));
  });

  svr.set_mount_point("/", "./public");  // serves the demo front end
  const char* port = std::getenv("PORT");
  const char* host = std::getenv("HOST");
  int p = port ? std::atoi(port) : 8080;
  std::cout << "Bestdeals running on http://" << (host ? host : "127.0.0.1") << ":" << p << std::endl;
  svr.listen(host ? host : "127.0.0.1", p);
  return 0;
}
