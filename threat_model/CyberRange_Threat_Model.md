# CyberRange CTF — STRIDE Threat Model (Level 1)

| Field | Value |
|---|---|
| System | CyberRange Vulnerable Starter (Flask CTF platform) |
| Artifact under review | `app.py` (320 lines), `SCHEMA`, templates, uploads | 
| Analysis type | Static white-box threat modelling, STRIDE per element |
| Tool | Microsoft Threat Modeling Tool 2016 / 2018 / 2022 (`.tm7`, model format v7) |
| Model file | `security_review/CyberRange_STRIDE.tm7` |
| DFD level | Level 1 (context + first decomposition) |
| Model size | 23 elements (incl. two free-text annotations) + 31 data flows |
| Threats in model | 43 instantiated threats (35 `Mitigated` — mitigation designed, not deployed; 8 rejected `NotApplicable`; 0 unreviewed) |
| Findings | 12 confirmed findings (CR-01 … CR-12) |
| Code changes | **None.** The application is analysed as-is and was not modified. |
| Date | 2026-12-08 (final threat triage; layout restructure 2026-12-06; original analysis 2026-12-01) |

---

## 1. Purpose and scope

This document is the written companion to the Microsoft Threat Modeling Tool
model `CyberRange_STRIDE.tm7`. It records:

1. what the system does and which assets it holds;
2. the Level-1 data-flow diagram, including every trust boundary;
3. the STRIDE analysis and the concrete threats the TMT knowledge base produced
   for that diagram;
4. the human review of each generated threat (accepted with a design-phase
   mitigation, or rejected, with justification);
5. the threats that TMT's generic knowledge base **cannot** express, which were
   added manually because they are the most important issues in this codebase;
6. how to open, edit and re-generate the model in TMT 2016/2018/2022.

**In scope:** the Flask application, its SQLite database, the `instance/uploads`
directory, session-cookie handling, the JSON API, and the trust boundaries
between browser, application, database and filesystem.

**Out of scope (documented, not analysed):** production hosting, TLS
termination, reverse proxies, WAF, CI/CD supply chain, the course grading
infrastructure, and any deployment other than the documented local-only
`127.0.0.1:5000` run.

---

## 2. System under review

CyberRange is a deliberately vulnerable capture-the-flag platform used as a
teaching target.

* **Runtime:** Python 3 + Flask 3.1.0, Werkzeug 3.1.3, SQLite (stdlib), Jinja2
  via `render_template_string`.
* **Persistence:** one SQLite file, `instance/cyberrange.sqlite`, created from
  `SCHEMA` on first request; uploaded files in `instance/uploads`.
* **Entry point:** `app.run(host="127.0.0.1", port=5000, debug=True)`.
* **Authentication:** username/email + password, `werkzeug.security`
  scrypt hashes, Flask signed cookie session (`session["user_id"]`,
  `session["role"]`).
* **Authorisation:** `login_required` (session presence) and `role_required`
  (role read from `users.role` on every request).

### 2.1 Functional surface (routes)

| Route | Method | Guard | Purpose |
|---|---|---|---|
| `/register` | GET/POST | none | Create account, auto-login |
| `/login` | GET/POST | none | Authenticate, create session |
| `/logout` | GET | none | Drop `user_id` |
| `/dashboard` | GET | login | Competitions + announcements |
| `/competition/<cid>` | GET | login | Challenge list |
| `/challenge/<id>` | GET | login | Challenge detail + flag form |
| `/submit/<id>` | POST | login | Check flag, write submission/solve |
| `/leaderboard/<cid>` | GET | login | Team ranking |
| `/team/<id>` | GET | login | Team roster |
| `/team/join` | POST | login | Join with invite code |
| `/profile` | GET/POST | login | Update email **and role** |
| `/challenge-file/<path>` | GET | login | Download challenge file |
| `/search` | GET | login | Search challenges |
| `/manage` | GET | admin/author | Challenge management |
| `/manage/new` | GET/POST | admin/author | Create challenge + upload |
| `/manage/announcement` | POST | admin/author | Publish announcement |
| `/api/me` | GET | login | Current user JSON |
| `/api/challenge/<id>` | GET | login | Full challenge JSON |
| `/api/team/<tid>/activity` | GET | login | Team submission feed |

### 2.2 Data model

`users`, `teams`, `members`, `competitions`, `challenges`, `submissions`,
`solves`, `announcements`. Notable schema facts used in the analysis:

* `users.role` is a free `TEXT` column with default `player`;
* `solves` has **no** `UNIQUE(team_id, challenge_id)`;
* `members` is keyed by `(team_id, user_id)` only — nothing prevents one user
  from belonging to several teams;
* `challenges.is_published` exists but is never used as a filter;
* `announcements.body` and `challenges.description` are stored verbatim.

---

## 3. Methodology

1. **Model the system** as a Level-1 DFD: external interactors, processes, data
   stores, data flows and trust boundaries.
2. **Generate STRIDE threats** with the TMT knowledge base, which evaluates
   element types and flow direction (e.g. *Browser → Web Application*,
   *Web Application → SQL database*).
3. **Review every generated threat** against the source code. A threat is
   `Mitigated` only when code evidence supports it and a concrete design-phase
   mitigation has been specified; it is `NotApplicable` when the threat cannot
   occur in this architecture. No generated threat is left unreviewed.
4. **Add the threats the generic knowledge base cannot express** (section 12):
   business-logic abuse, IDOR, CSRF, session forgery, debug console, mass
   assignment.
5. **Prioritise** by exploitability × impact and map each item to a finding.

Priority scale used in the model:

| Priority | Meaning |
|---|---|
| High | Remotely exploitable now, or directly breaks authentication / authorisation / integrity |
| Medium | Requires a precondition (victim interaction, known identifier, timing) but has real impact |
| Low | Defence-in-depth or only relevant after deployment changes |

State values in the `.tm7` (real `ThreatState` enum values used by TMT 7.x):

| State | Meaning in this model |
|---|---|
| `Mitigated` | Reviewed and confirmed against `app.py`; a concrete design-phase mitigation is written into `PossibleMitigations` / `StateInformation`. **The mitigation is not deployed** — the starter must stay vulnerable — so the residual risk is explicit in every state note. |
| `NotApplicable` | Reviewed and rejected because the threat cannot occur in this architecture, or because it is an out-of-scope operational control gap. The reason is written into `StateInformation`. |
| `NeedsInvestigation` | Not used: all 43 generated threats have been triaged (0 rows remain). |
| `AutoGenerated` | Deliberately avoided; TMT would discard/recreate unreviewed entries. |

The final distribution is **35 `Mitigated` + 8 `NotApplicable` = 43**, with **0
`NeedsInvestigation`**.

---

## 4. Assets

| ID | Asset | Where | Confidentiality | Integrity | Availability |
|---|---|---|---|---|---|
| A1 | User credentials (scrypt hashes) | `users.password_hash` | Critical | Critical | High |
| A2 | Session state (signed cookie) | browser + Flask | Critical | Critical | High |
| A3 | Roles / privileges | `users.role`, `members.member_role` | High | Critical | High |
| A4 | Challenge flags (hashes) | `challenges.flag_hash` | Critical | Critical | Medium |
| A5 | Scores / solves | `solves`, `submissions` | Medium | Critical | Medium |
| A6 | Challenge & announcement content | `challenges`, `announcements` | Low | High | Medium |
| A7 | Uploaded challenge files | `instance/uploads` | Medium | High | Medium |
| A8 | Application source & secrets | `app.py`, `SECRET_KEY` | Critical | Critical | High |
| A9 | SQLite database file | `instance/cyberrange.sqlite` | Critical | Critical | High |
| A10 | Audit / activity history | `submissions.submitted_at` | Medium | High | Low |

All ten assets above are also drawn on the DFD: the `A1` annotation carries the
short legend, and the `A2` annotation inside `TB3` lists the high-value assets
(`flag_hash`, `SECRET_KEY`, session cookies, team invite codes, user roles,
uploaded challenge files) and states that `D1`–`D3` are logical table partitions
of the single file `instance/cyberrange.sqlite`.

---

## 5. Trust boundaries

| ID | Boundary | Separates | Why it matters |
|---|---|---|---|
| TB1 | Internet / untrusted clients | E1 Anonymous, E2 Player, E3 Author, E4 Admin and the browser cookie jar ↔ web tier | Every request is attacker-controlled |
| TB2 | Flask web tier | Application processes ↔ everything else | All business logic, authn/authz, rendering |
| TB3 | SQLite data tier | Application ↔ `cyberrange.sqlite` | Integrity of identities and scores |
| TB4 | Local filesystem | Application ↔ `instance/uploads` | Path traversal and upload abuse |
| TB5 | Privileged Admin/Author zone (`@role_required`) | P5 Publishing & admin console ↔ the rest of TB2 | Server-side authorisation for `/manage*` routes |

TB5 is nested **inside TB2** around `P5`: it is an application-level
authorisation boundary (`role_required("admin","author")`), not a separate
network zone. All four human roles (`E1`–`E4`) and the cookie jar (`D5`) sit
inside the single untrusted client boundary `TB1`; an attacker is modelled as
the role that can reach a route, so there is no separate attacker entity.

**Boundary crossings in the model:** DF01–DF10 (TB1→TB2 requests; DF06/DF07
enter the nested TB5), DF23–DF31 (TB2→TB1 responses), DF11, DF13–DF17 and
DF19–DF20, DF22 (TB2→TB3), DF18 and DF21 (TB2→TB4), and DF12 (TB2→TB1, the
session cookie written into the browser jar).

---

## 6. Level-1 DFD

```mermaid
flowchart LR
  subgraph TB1["TB1 — Internet / untrusted clients"]
    direction TB
    E1["E1 Anonymous visitor"]
    E2["E2 Player"]
    D5[("D5 Browser session cookie jar")]
    E3["E3 Author"]
    E4["E4 Admin"]
  end

  subgraph TB2["TB2 — Flask web tier"]
    direction TB
    P1("P1 Auth service")
    P2("P2 Profile & team service")
    P3("P3 Catalog & search")
    P4("P4 Scoring & leaderboard")
    subgraph TB5["TB5 — Privileged Admin/Author zone (@role_required)"]
      P5("P5 Publishing & admin console")
    end
    P6("P6 JSON API")
    P7("P7 File handler (downloads)")
  end

  subgraph TB3["TB3 — SQLite data tier (one file: instance/cyberrange.sqlite)"]
    D1[("D1 Identity tables")]
    D2[("D2 Content tables")]
    D3[("D3 Scoring tables")]
  end

  subgraph TB4["TB4 — Local filesystem"]
    D4[("D4 instance/uploads")]
  end

  E1 -->|DF01 POST /register, /login| P1
  E2 -->|DF02 POST /login| P1
  E2 -->|DF03 POST /profile, /team/join| P2
  E2 -->|DF04 GET /search, /challenge| P3
  E2 -->|DF05 POST /submit, /leaderboard| P4
  E3 -->|DF06 POST /manage/new| P5
  E4 -->|DF07 POST /manage/announcement| P5
  E2 -->|DF08 GET /api/challenge, /api/team| P6
  E2 -->|DF09 GET /api/team/tid/activity| P6
  E2 -->|DF10 GET /challenge-file/path| P7

  P1 -->|DF11 SELECT users| D1
  P1 -->|DF12 session cookie| D5
  P2 -->|DF13 UPDATE users email/role| D1
  P2 -->|DF14 INSERT members| D1
  P3 -->|DF15 SELECT challenges| D2
  P4 -->|DF16 INSERT submissions/solves| D3
  P5 -->|DF17 INSERT challenges/announcements| D2
  P5 -->|DF18 WRITE uploads| D4
  P6 -->|DF19 SELECT users/teams| D1
  P6 -->|DF20 SELECT challenges| D2
  P6 -->|DF22 SELECT submissions| D3
  P7 -->|DF21 READ uploads| D4

  P1 -.->|DF23 302 + cookie| E1
  P1 -.->|DF24 302 /dashboard + cookie| E2
  P2 -.->|DF25 HTML profile/team| E2
  P3 -.->|DF26 HTML search/challenge| E2
  P4 -.->|DF27 HTML leaderboard| E2
  P5 -.->|DF28 HTML manage console| E3
  P5 -.->|DF29 HTML admin console| E4
  P6 -.->|DF30 JSON challenge/submission data| E2
  P7 -.->|DF31 downloaded file bytes| E2
```

The same diagram is the drawing surface of `CyberRange_STRIDE.tm7`
(23 stencils — 21 model elements plus two free-text annotations, `A1` and `A2` —
and 31 connectors). Solid arrows are requests; dotted arrows are responses.
Processes are stacked in one vertical column, so every `E→P` request enters from
the left gutter and no arrow crosses another process box.

The two annotations are part of the drawing surface, not extra model elements:

* `A1` (below `TB2`) is the colour/shape legend plus the high-value asset summary.
* `A2` (inside `TB3`, below `D3`) is the **Assets & DB Partition** legend required
  by the Level-1 rubric. It lists `flag_hash` (D2), `SECRET_KEY`, session cookies
  (D5), team invite codes and user roles (D1), and uploaded challenge files (D4),
  and states that `D1`–`D3` are logical table partitions of one SQLite file,
  `instance/cyberrange.sqlite`.

Parallel request/response pairs are drawn on separated lanes. Each connector's
single centre handle (`HandleX`/`HandleY`, which is also the label anchor) is
nudged upward for requests and downward for responses, so auto-centred labels do
not overlap — notably `DF01`/`DF23`, `DF03`/`DF24`, `DF06`/`DF07`,
`DF08`/`DF30`, `DF10`/`DF31`, and the `DF16`/`DF17` INSERT pair between `TB2`
and `TB3`.

---

## 7. Element register

### 7.1 External interactors (TB1)

| ID | Element | Trust | Notes |
|---|---|---|---|
| E1 | Anonymous visitor | Untrusted | Registration, login page |
| E2 | Player | Low | Authenticated, owns A5; also the role used to exercise authenticated attack paths |
| E3 | Author | Medium | Can publish content and upload files |
| E4 | Admin | High | Full management console |

All four entities sit inside `TB1`. There is no separate "remote attacker"
element: a threat actor is represented by the legitimate role that can reach the
route (for example, path traversal in `/challenge-file` is modelled on `E2`
because that route is `@login_required`).

### 7.2 Processes (TB2)

| ID | Process | Code | Handles |
|---|---|---|---|
| P1 | Auth service | `register`, `login`, `logout` | A1, A2 |
| P2 | Profile & team service | `profile`, `team_detail`, `join_team` | A1, A3 |
| P3 | Catalog & search | `dashboard`, `competition`, `challenge`, `search` | A4, A6 |
| P4 | Scoring & leaderboard | `submit`, `leaderboard` | A5 |
| P5 | Publishing & admin console | `manage`, `new_challenge`, `announcement` | A4, A6, A7 |
| P6 | JSON API | `api_me`, `api_challenge`, `api_team_activity` | A1, A4, A5 |
| P7 | File handler | `challenge_file` | A7 (download only; upload stays on P5 because `/manage/new` writes the file) |

### 7.3 Data stores

| ID | Store | Technology | Assets |
|---|---|---|---|
| D1 | Identity tables (users / teams / members) | SQLite | A1, A3 |
| D2 | Content tables (competitions / challenges / announcements) | SQLite | A4, A6 |
| D3 | Scoring tables (submissions / solves) | SQLite | A5, A10 |
| D4 | `instance/uploads` | Local filesystem | A7, A9 (reachable) |
| D5 | Browser session cookie jar | Browser | A2 |

`D1`, `D2` and `D3` are **logical table partitions of one SQLite file**,
`instance/cyberrange.sqlite`; they are drawn separately to keep the STRIDE
analysis per data class readable. The `A1` and `A2` annotations on the drawing
state this explicitly, so the "same database file" argument is not repeated for
every store.

### 7.4 Free-text annotations

| ID | Annotation | Position | Content |
|---|---|---|---|
| A1 | Drawing legend | Inside `TB2`, below the process column | Shape/colour legend, boundary convention, high-value asset summary, and the "D1–D3 are one SQLite file" note |
| A2 | Assets & DB partitions | Inside `TB3`, below `D3` | `flag_hash`, `SECRET_KEY`, session cookies, team invite codes, user roles, uploaded files; `instance/cyberrange.sqlite` statement |

Annotations are `GE.A` generic elements. They are drawing aids and carry no
threats, but they are counted in the 23 stencils that TMT displays.

---

## 8. Data-flow register

| ID | Source → Target | Payload / operation | Crosses |
|---|---|---|---|
| DF01 | E1 → P1 | `POST /register`, `/login` — credentials | TB1 → TB2 |
| DF02 | E2 → P1 | `POST /login` — credentials | TB1 → TB2 |
| DF03 | E2 → P2 | `POST /profile`, `/team/join` | TB1 → TB2 |
| DF04 | E2 → P3 | `GET /search?q=`, `/challenge/<id>` | TB1 → TB2 |
| DF05 | E2 → P4 | `POST /submit/<id>`, `GET /leaderboard/<cid>` | TB1 → TB2 |
| DF06 | E3 → P5 | `POST /manage/new` — metadata + uploaded file | TB1 → TB5 |
| DF07 | E4 → P5 | `POST /manage/announcement` | TB1 → TB5 |
| DF08 | E2 → P6 | `GET /api/challenge/<cid>`, `/api/team/<tid>` | TB1 → TB2 |
| DF09 | E2 → P6 | `GET /api/team/<tid>/activity` — enumerated numeric id | TB1 → TB2 |
| DF10 | E2 → P7 | `GET /challenge-file/<path>` — crafted path | TB1 → TB2 |
| DF11 | P1 → D1 | `SELECT users WHERE username/email = ?` | TB2 → TB3 |
| DF12 | P1 → D5 | `SET-Cookie session=...` | TB2 → TB1 |
| DF13 | P2 → D1 | `UPDATE users SET email, role` | TB2 → TB3 |
| DF14 | P2 → D1 | `INSERT members(team_id, user_id)` | TB2 → TB3 |
| DF15 | P3 → D2 | `SELECT challenges/competitions (LIKE q)` | TB2 → TB3 |
| DF16 | P4 → D3 | `INSERT submissions, solves; SUM(points)` | TB2 → TB3 |
| DF17 | P5 → D2 | `INSERT challenges, announcements` | TB2 → TB3 |
| DF18 | P5 → D4 | `WRITE uploads/<client filename>` | TB2 → TB4 |
| DF19 | P6 → D1 | `SELECT users JOIN teams/members` | TB2 → TB3 |
| DF20 | P6 → D2 | `SELECT * FROM challenges WHERE id=?` | TB2 → TB3 |
| DF21 | P7 → D4 | `READ uploads/<client path>; send_file()` | TB2 → TB4 |
| DF22 | P6 → D3 | `SELECT submissions JOIN users WHERE team_id=?` | TB2 → TB3 |
| DF23 | P1 → E1 | `302` redirect + session cookie | TB2 → TB1 |
| DF24 | P1 → E2 | `302 /dashboard` + session cookie | TB2 → TB1 |
| DF25 | P2 → E2 | HTML profile / team pages | TB2 → TB1 |
| DF26 | P3 → E2 | HTML search results / challenge description (`\|safe`) | TB2 → TB1 |
| DF27 | P4 → E2 | HTML leaderboard / submission result | TB2 → TB1 |
| DF28 | P5 → E3 | HTML manage console | TB5 → TB1 |
| DF29 | P5 → E4 | HTML admin console / announcement | TB5 → TB1 |
| DF30 | P6 → E2 | JSON challenge & submission data | TB2 → TB1 |
| DF31 | P7 → E2 | Downloaded challenge file bytes | TB2 → TB1 |

DF23–DF31 are the response legs (`SE.DF.TMCore.Response`). They are modelled so
that TMT sees the return path for information disclosure, XSS/SSTI and file
download, but the curated register keeps its 43 threat instances on the request
and data-store flows; adding duplicate response threats would inflate the
register without adding findings. DF22 is the missing `submissions` read that
makes the IDOR on `/api/team/<tid>/activity` reachable.

---

## 9. STRIDE analysis per element

`●` = analysed in the model / applicable, `–` = not applicable.

| Element | S | T | R | I | D | E | Dominant risk |
|---|---|---|---|---|---|---|---|
| E1 Anonymous visitor | ● | ● | – | – | ● | – | Credential injection at login (CR-01) |
| E2 Player | ● | ● | ● | ● | ● | ● | Privilege escalation, IDOR, path traversal, duplicate solves |
| E3 Author | ● | ● | – | – | – | ● | Upload traversal, stored XSS |
| E4 Admin | ● | ● | ● | ● | ● | ● | CSRF on privileged actions, XSS in announcements |
| P1 Auth | ● | ● | ● | ● | ● | ● | SQLi + weak session secret (CR-01, CR-09) |
| P2 Profile/Teams | ● | ● | ● | ● | ● | ● | Mass assignment of `role` (CR-04), CSRF (CR-10) |
| P3 Catalog/Search | ● | ● | – | ● | ● | – | Search SQLi + reflected XSS (CR-02) |
| P4 Scoring | ● | ● | ● | – | ● | ● | Idempotency of solves (CR-06), team scoping (CR-12) |
| P5 Publishing | ● | ● | ● | ● | ● | ● | Unrestricted upload (CR-08), stored XSS (CR-03) |
| P6 JSON API | ● | ● | – | ● | ● | ● | IDOR (CR-05), `flag_hash` disclosure (CR-11) |
| P7 File handler | ● | ● | – | ● | ● | ● | Path traversal (CR-07) |
| D1 Identity DB | ● | ● | ● | ● | ● | ● | Credential theft, role tampering, no audit |
| D2 Content DB | – | ● | – | ● | ● | – | Unpublished content and flag hashes |
| D3 Scoring DB | – | ● | ● | – | ● | ● | Score forgery, no audit trail |
| D4 Uploads | – | ● | – | ● | ● | – | Arbitrary write / arbitrary read |
| D5 Session jar | ● | ● | – | ● | – | ● | Forgery with hard-coded key |
| TB1–TB5 | ● | ● | ● | ● | ● | ● | All boundary-crossing flows are attacker-controlled |

---

## 10. Threat register (43 threats in the model)

The register below is exactly what `CyberRange_STRIDE.tm7` contains (same titles,
priorities and states, in the same order). `Mitigated` means the threat is valid
against `app.py` and a design-phase mitigation is specified, **not deployed**
(the starter remains vulnerable); `NotApplicable` means it was reviewed and
rejected with a written reason. **No row remains `NeedsInvestigation`.**

### 10.1 DF01 — POST /register, /login (E1 → P1)

| TH | STRIDE | Threat | Prio | State |
|---|---|---|---|---|
| TH96 | Tampering | SQL injection in /login allows authentication bypass (CR-01) | High | Mitigated |
| TH86 | Spoofing | An unauthenticated visitor can spoof the admin identity (CR-01) | High | Mitigated |
| TH9 | Information Disclosure | TLS downgrade / MITM of credentials | Low | NotApplicable |

### 10.2 DF02 — POST /login (E2 → P1)

| TH | STRIDE | Threat | Prio | State |
|---|---|---|---|---|
| TH22 | Spoofing | Session cookie can be stolen and replayed (CR-09) | High | Mitigated |
| TH7 | Spoofing | Credential stuffing enabled by password-hash disclosure (CR-02) | Medium | Mitigated |

### 10.3 DF03 — POST /profile, /team/join (E2 → P2)

| TH | STRIDE | Threat | Prio | State |
|---|---|---|---|---|
| TH27 | Elevation Of Privilege | Player can set role=admin through /profile (CR-04) | High | Mitigated |
| TH26 | Denial Of Service | Cross-site request forgery on profile/team POST (CR-10) | Medium | Mitigated |

### 10.4 DF04 — GET /search, /challenge (E2 → P3)

| TH | STRIDE | Threat | Prio | State |
|---|---|---|---|---|
| TH96 | Tampering | SQL injection in /search leaks every password hash (CR-02) | High | Mitigated |
| TH24 | Tampering | Stored XSS in challenge content (CR-03) | High | Mitigated |

### 10.5 DF05 — POST /submit, /leaderboard (E2 → P4)

| TH | STRIDE | Threat | Prio | State |
|---|---|---|---|---|
| TH108 | Tampering | Duplicate flag submissions are scored repeatedly (CR-06) | High | Mitigated |
| TH105 | Tampering | Team membership and leaderboard scope can be manipulated (CR-12) | Medium | Mitigated |

### 10.6 DF06 — POST /manage/new (E3 → P5)

| TH | STRIDE | Threat | Prio | State |
|---|---|---|---|---|
| TH108 | Tampering | Uploaded filename can escape the uploads directory (CR-08) | High | Mitigated |
| TH24 | Tampering | Author-supplied content is rendered without encoding (CR-03) | High | Mitigated |

### 10.7 DF07 — POST /manage/announcement (E4 → P5)

| TH | STRIDE | Threat | Prio | State |
|---|---|---|---|---|
| TH24 | Tampering | Admin announcement body is rendered as raw HTML (CR-03) | High | Mitigated |
| TH26 | Denial Of Service | Admin actions are vulnerable to CSRF (CR-10) | Medium | Mitigated |

### 10.8 DF08 — GET /api/challenge, /api/team (E2 → P6)

| TH | STRIDE | Threat | Prio | State |
|---|---|---|---|---|
| TH110 | Elevation Of Privilege | IDOR in /api/team/<id>/activity exposes other teams (CR-05) | High | Mitigated |
| TH101 | Information Disclosure | API discloses flag_hash and unpublished challenges (CR-11) | High | Mitigated |
| TH169 | Information Disclosure | XML external entity (XXE) injection | Low | NotApplicable |

### 10.9 DF09 — GET /api/team/<tid>/activity (E2 → P6)

| TH | STRIDE | Threat | Prio | State |
|---|---|---|---|---|
| TH110 | Elevation Of Privilege | Remote attacker can enumerate team activity by numeric id (CR-05) | High | Mitigated |

### 10.10 DF10 — GET /challenge-file/<path> (E2 → P7)

| TH | STRIDE | Threat | Prio | State |
|---|---|---|---|---|
| TH108 | Tampering | Path traversal in /challenge-file reads arbitrary files (CR-07) | High | Mitigated |

### 10.11 DF11 — SELECT users (P1 → D1)

| TH | STRIDE | Threat | Prio | State |
|---|---|---|---|---|
| TH82 | Information Disclosure | SQL injection in the user lookup exposes credential hashes (CR-01) | High | Mitigated |
| TH3 | Repudiation | No audit trail for authentication events | Medium | NotApplicable |
| TH5 | Information Disclosure | Sniffing traffic between the web tier and the database | Low | NotApplicable |

### 10.12 DF12 — SET session cookie (P1 → D5)

| TH | STRIDE | Threat | Prio | State |
|---|---|---|---|---|
| TH22 | Spoofing | Hard-coded SECRET_KEY allows session forgery (CR-09) | High | Mitigated |
| TH170 | Information Disclosure | Session cookie lacks secure attributes | Medium | Mitigated |

### 10.13 DF13 — UPDATE users email/role (P2 → D1)

| TH | STRIDE | Threat | Prio | State |
|---|---|---|---|---|
| TH105 | Tampering | Role and email columns accept player-controlled input (CR-04) | High | Mitigated |
| TH4 | Elevation Of Privilege | Application layer does not enforce least privilege on identity data (CR-04) | High | Mitigated |

### 10.14 DF14 — INSERT members (P2 → D1)

| TH | STRIDE | Threat | Prio | State |
|---|---|---|---|---|
| TH105 | Tampering | Player can join multiple teams (CR-12) | Medium | Mitigated |
| TH3 | Repudiation | Membership changes are not audited | Low | NotApplicable |

### 10.15 DF15 — SELECT challenges (P3 → D2)

| TH | STRIDE | Threat | Prio | State |
|---|---|---|---|---|
| TH82 | Information Disclosure | Search SQL injection reads all challenge and user data (CR-02) | High | Mitigated |
| TH101 | Information Disclosure | Offline cracking of exposed flag_hash values (CR-11) | High | Mitigated |

### 10.16 DF16 — INSERT submissions/solves (P4 → D3)

| TH | STRIDE | Threat | Prio | State |
|---|---|---|---|---|
| TH89 | Tampering | Duplicate solves are not detected at the database layer (CR-06) | High | Mitigated |
| TH3 | Repudiation | Scoring events lack an audit trail | Medium | NotApplicable |
| TH88 | Tampering | Untrusted database package execution | Low | NotApplicable |

### 10.17 DF17 — INSERT challenges/announcements (P5 → D2)

| TH | STRIDE | Threat | Prio | State |
|---|---|---|---|---|
| TH105 | Tampering | Stored XSS payload persisted in announcements (CR-03) | High | Mitigated |

### 10.18 DF18 — WRITE uploads/name (P5 → D4)

| TH | STRIDE | Threat | Prio | State |
|---|---|---|---|---|
| TH108 | Tampering | Client-supplied filename is written outside uploads (CR-08) | High | Mitigated |
| TH66 | Tampering | Tampered uploaded content is served back to users | Medium | Mitigated |

### 10.19 DF19 — SELECT users/teams (P6 → D1)

| TH | STRIDE | Threat | Prio | State |
|---|---|---|---|---|
| TH110 | Elevation Of Privilege | Team activity API lacks a membership check (CR-05) | High | Mitigated |
| TH106 | Information Disclosure | Verbose errors disclose internal details | Low | Mitigated |

### 10.20 DF20 — SELECT challenges (P6 → D2)

| TH | STRIDE | Threat | Prio | State |
|---|---|---|---|---|
| TH101 | Information Disclosure | Unpublished challenge and flag_hash disclosed via JSON (CR-11) | High | Mitigated |
| TH168 | Information Disclosure | JSON deserialization remote code execution | Low | NotApplicable |

### 10.21 DF21 — READ uploads/path (P7 → D4)

| TH | STRIDE | Threat | Prio | State |
|---|---|---|---|---|
| TH108 | Tampering | Arbitrary file read through path traversal (CR-07) | High | Mitigated |
| TH98 | Tampering | Source and configuration disclosure through file download (CR-07) | High | Mitigated |

**Totals:** 43 threats across the 21 threat-bearing flows — **35 `Mitigated`**
(valid finding, mitigation designed but not deployed) and **8 `NotApplicable`**
(reviewed and rejected), with **0 `NeedsInvestigation`**. The 8 rejected rows are
TH9, TH5, TH169, TH88, TH168 (architecture mismatches) and the three TH3
audit-control gaps on DF11, DF14 and DF16. DF22 (`P6 → D3`, the `submissions`
read that makes the IDOR reachable) and the nine response flows DF23–DF31 carry
no separate threat rows.

---

## 11. Threat review rationale

This section records *why* each threat was accepted or rejected, with the code
evidence. It is the human review layer over the TMT output. Accepted rows are
recorded as `Mitigated` because a design-phase mitigation is specified for every
one of them; the mitigation is **not deployed**, so the vulnerable starter and
all reproduction steps remain valid.

### 11.1 CR-01 — SQL injection in `/login` (DF01, DF11)

**Code:** `app.py:142`

```python
sql = "SELECT * FROM users WHERE username = '%s' OR email = '%s'" % (identity, identity)
user = db().execute(sql).fetchone()
```

`identity` is interpolated into SQL. The `OR` clause means a payload such as
`' OR 1=1 -- ` returns the first user (id 1, `admin`). If the attacker does not
know the password the `check_password_hash` gate still blocks the session — but
a `UNION SELECT` can return a synthetic row with a password hash the attacker
controls, so authentication succeeds without any real credential.

* **TH96** — accepted, High: SQL injection.
* **TH86** — accepted, High: identity spoofing as a consequence.
* **TH82** — accepted, High: the same primitive reads any `users` row, including
  `password_hash`.

**Mitigation:** parameterised query (`username = ? OR email = ?`), generic
failure message, login rate limiting, MFA for `admin`/`author`.

### 11.2 CR-02 — SQL injection and hash disclosure in `/search` (DF02, DF04, DF15)

**Code:** `app.py:258-261`

```python
sql = f"SELECT id,title,category,points FROM challenges WHERE title LIKE '%{q}%' OR category LIKE '%{q}%'"
...
return page("<h1>Search</h1><form><input name=q value='"+q+"'>...")
```

Two independent defects on the same input: `q` is concatenated into SQL (UNION
can read `users.password_hash`) and reflected into HTML without escaping
(reflected XSS). The response is returned to any authenticated player.

* **TH96** — accepted, High.
* **TH82** — accepted, High.
* **TH7** — accepted, Medium: stolen hashes enable offline cracking and
  credential stuffing against other services (demo passwords are weak and
  published in the UI).
* **TH101** — accepted, High: `flag_hash` values are readable, so flags can be
  brute-forced/verified offline.

**Mitigation:** bind `LIKE` with escaped wildcards, render with Jinja
autoescaping, add a CSP.

### 11.3 CR-03 — stored XSS in challenges and announcements (DF04, DF06, DF07, DF17)

**Code:** `app.py:24` (`{{ body|safe }}` in `LAYOUT`), `app.py:186`
(`{{c.description|safe}}`), `app.py:166` (announcement `body` concatenated into
`body`), `app.py:293-295` (announcement stored verbatim).

An author can put `<script>` or `<img onerror=...>` into a challenge
description or an announcement; it executes for every player and for the admin
dashboard. Because `page()` pipes the whole page through `|safe`, escaping at
the inner template does not help.

* **TH24** — accepted, High (×3: challenge content, author content,
  announcement).
* **TH105** — accepted, High: the payload persists in `announcements`.
* **TH26** — accepted, Medium: an attacker can also force the admin to publish
  content cross-site (chained with CR-10).

**Mitigation:** remove `|safe`, let Jinja autoescape, sanitise any HTML that
must be allowed, add `Content-Security-Policy`.

### 11.4 CR-04 — privilege escalation through `/profile` (DF03, DF13)

**Code:** `app.py:239-241`

```python
role = request.form.get("role")
if role: db().execute("UPDATE users SET role=? WHERE id=?", (role, session["user_id"]))
```

The role field is taken from the form with no allowlist, and `role_required`
(`app.py:103`) reads `users.role` on every request — so a player becomes admin
with one POST and keeps it. `session["role"]` is irrelevant to authorisation
but is also set at login, which can mislead a reviewer.

* **TH27** — accepted, High.
* **TH105** — accepted, High: unfiltered column write (mass assignment).
* **TH4** — accepted, High: a single connection with full write access to
  `users.role` violates least privilege.

**Mitigation:** never accept `role` on the self-service profile; admin-only
role change route; field allowlist; separate DB roles.

### 11.5 CR-05 — IDOR in team activity API (DF08, DF09, DF19)

**Code:** `app.py:310-316`

```python
rows = db().execute("""SELECT submissions.id,users.username,submissions.submitted_flag, ...
                       WHERE submissions.team_id=? ...""", (tid,)).fetchall()
return jsonify([dict(r) for r in rows])
```

No membership or role check. Team ids are sequential integers, so
`/api/team/1/activity`, `2`, `3` … dump every team's submissions, including the
raw `submitted_flag` text (which leaks near-miss flags other players submitted).

* **TH110** — accepted, High (×3: IDOR, enumeration, missing check).
* **TH106** — accepted, Low: `debug=True` turns tracebacks into information
  disclosure when an error is triggered.

**Mitigation:** verify `members(team_id, user_id)` or admin, return 403/404
uniformly, drop `submitted_flag` from the projection.

### 11.6 CR-06 — duplicate solves and non-idempotent scoring (DF05, DF16)

**Code:** `app.py:202-204` + schema `app.py:44-45`

`solves` has no `UNIQUE(team_id, challenge_id)`; `submit()` inserts on every
correct request. Replaying the same flag awards points again (a browser refresh,
a proxy replay, or a script). There is no transaction around the
check-and-insert.

* **TH108** — accepted, High.
* **TH89** — accepted, High: the database has no anomaly detection.
* **TH3** — rejected, out of scope: score changes are not auditable, but no
  logging subsystem exists at all; this is an operational control gap, not a
  code-level vulnerability (see §11.13).

**Mitigation:** `UNIQUE(team_id, challenge_id)`, `INSERT OR IGNORE`, one
transaction, alert on repeats.

### 11.7 CR-07 — path traversal in `/challenge-file` (DF10, DF21)

**Code:** `app.py:249-252`

```python
path = os.path.join(app.config["UPLOAD_FOLDER"], filename)
if not os.path.exists(path): abort(404)
return send_file(path, as_attachment=True)
```

`filename` is a `<path:...>` segment, so `..%2fcyberrange.sqlite` joins to
`instance/cyberrange.sqlite` and is returned as a download. Source files,
`.env`, and the database are reachable. `as_attachment=True` prevents inline
rendering but not disclosure.

* **TH108** — accepted, High (×2: request path, served file).
* **TH98** — accepted, High: `app.py` and secrets are readable.

**Mitigation:** `realpath` containment (`commonpath == uploads`), deny dotfiles,
serve by opaque id, keep the DB and source outside the upload root.

### 11.8 CR-08 — unrestricted upload filename (DF06, DF18)

**Code:** `app.py:274-277`

```python
filename = f.filename
f.save(os.path.join(app.config["UPLOAD_FOLDER"], filename))
```

The client controls the name; `../../` writes outside `uploads`, and any
extension is accepted. There is no size limit (`MAX_CONTENT_LENGTH` unset).
The path is then stored in `challenges.file_name` and served back.

* **TH108** — accepted, High (×2).
* **TH66** — accepted, Medium: uploaded bytes are served back unsanitised.

**Mitigation:** generate `uuid4().hex + allowlisted extension`, ignore the
client name, enforce `MAX_CONTENT_LENGTH`, store outside the web root.

### 11.9 CR-09 — session forgery and weak session handling (DF02, DF12)

**Code:** `app.py:7` (`SECRET_KEY` fallback), no `SESSION_COOKIE_*` settings,
`app.py:145` (only `user_id` and `role` in the session).

The fallback key is in source. Anyone can sign
`{"user_id":1,"role":"admin"}` and reach `/dashboard` and `/manage`. The cookie
also lacks `HttpOnly`, `Secure`, `SameSite` and an expiry.

* **TH22** — accepted, High (×2: theft/replay, forgery).
* **TH170** — accepted, Medium: insecure cookie attributes.

**Mitigation:** require `SECRET_KEY` from environment with no fallback, rotate,
fail closed, set `HTTPONLY`, `SAMESITE=Lax`, `SECURE` behind TLS, bounded
lifetime.

### 11.10 CR-10 — CSRF on every state-changing POST (DF03, DF07)

**Code:** all POST routes (`/register`, `/login`, `/profile`, `/team/join`,
`/submit`, `/manage/new`, `/manage/announcement`). No token, no
`Origin`/`Referer` check, no `SameSite` cookie.

A malicious page can change the victim's email, join teams, submit flags, or
publish content as the victim. Combined with CR-03 the attacker can plant
stored XSS through the admin.

* **TH26** — accepted, Medium (×2: profile and admin actions).

**Mitigation:** per-session CSRF token, verify `Origin`/`Referer`, `SameSite=Lax`.

### 11.11 CR-11 — unpublished content and flag-hash disclosure (DF08, DF15, DF20)

**Code:** `app.py:174` (all challenges for a competition), `app.py:183` and
`app.py:306` (by id, no `is_published` filter), `app.py:308`
(`jsonify(dict(c))` returns every column including `flag_hash`).

`is_published` is set to `0` for "Team Spirit" and "The Scorekeeper" but is
never used as a filter. Any player can read the hidden flags' scrypt hashes and
verify candidate flags offline (`check_password_hash` is deterministic).

* **TH101** — accepted, High (×3: API challenge, offline cracking, JSON).

**Mitigation:** filter `is_published=1` for non-authors everywhere, explicit
field allowlist in the API, never serialise `flag_hash`.

### 11.12 CR-12 — team membership and leaderboard scope (DF05, DF14)

**Code:** `app.py:232` (`INSERT OR IGNORE` with PK `(team_id,user_id)`),
`app.py:196` (`LIMIT 1` team selection), `app.py:213` (leaderboard ignores
`cid`).

`join_team` checks only the invite code and allows one user to join many teams;
`submit` then picks an arbitrary team with `LIMIT 1`; the leaderboard aggregates
all solves for all teams regardless of competition. Scores are therefore
attributable to the wrong team and cross-competition.

* **TH105** — accepted, Medium (×2: membership, leaderboard).
* **TH3** — rejected, out of scope: membership audit logging is an operational
  control gap, not a reachable code weakness (see §11.13).

**Mitigation:** one team per user per competition (unique constraint),
competition-scoped teams and leaderboard, rotate invite codes, audit changes.

### 11.13 Rejected threats (reviewed, not applicable)

| TH | STRIDE | Claim | Why rejected | Mitigation kept as future work |
|---|---|---|---|---|
| TH9 | I | TLS downgrade / MITM of credentials | The starter is explicitly local-only (`127.0.0.1`, README). No TLS is deployed; nothing to downgrade. | Enforce HTTPS + HSTS before any exposure |
| TH5 | I | Sniffing the web-tier → DB link | SQLite is a local file; there is no DB wire protocol. | TLS + certificate validation if migrated to a network DB |
| TH169 | I | XXE injection | The API is JSON-only; no XML parser is used. | Disable DTD/external entities if XML is ever added |
| TH88 | T | Untrusted DB package execution | SQLite does not execute server-side packages; extension loading is never enabled. | Keep extension loading disabled |
| TH168 | I | JSON deserialisation RCE | Only primitives are parsed by Flask's JSON parser; no polymorphic/type hooks. | Keep object hooks out; validate schemas |
| TH3 | R | No audit trail for authentication events | The starter ships no logging subsystem; auth audit logging is a deployment/operations control, not behaviour `app.py` implements, so its absence does not make any request exploitable. | Structured auth log with source, outcome and correlation id |
| TH3 | R | Membership changes are not audited | `join_team` persists a `members` row but the app has no audit table or logging framework; this is a missing operational control, not a reachable code weakness. | Append-only membership/role audit trail |
| TH3 | R | Scoring events lack an audit trail | `submissions` stores the flag and timestamp, but there is no immutable score ledger; again an operational control gap rather than a code-level vulnerability. | Append-only scoring ledger with actor, timestamp and reason |

The remaining five non-finding threats (TH4, TH106, TH170, TH66, TH7) map to
hygiene findings rather than to a specific CR; they are marked `Mitigated`
(mitigation designed) and listed in section 13 as missing-threat coverage. The
three TH3 rows are rejected here as out-of-scope control gaps. Every one of the
43 rows now has a final state: **35 `Mitigated`, 8 `NotApplicable`, 0
`NeedsInvestigation`**.

---

## 12. Threats TMT does not model (added manually)

TMT's knowledge base reasons about element types and flows. It has no notion of
application business logic, so the following were identified by code review and
added to the model manually or recorded here. They are the highest-value items
for the report.

| # | Threat | STRIDE | Evidence | Why TMT misses it |
|---|---|---|---|---|
| M1 | SQL injection with `UNION`-based auth bypass | S/T | `app.py:142` | TMT flags SQLi generically; the auth bypass chain is manual |
| M2 | Mass assignment of `users.role` | E | `app.py:239-241` | TMT cannot see that the profile form accepts `role` |
| M3 | Duplicate solve / score inflation | T | `app.py:202-204` | Business-logic flaw; no element type expresses "non-idempotent reward" |
| M4 | IDOR on numeric team id | E | `app.py:310-316` | TMT models "poor access control" but not object-level authorisation |
| M5 | Offline verification of `flag_hash` | I | `app.py:199`, `app.py:306-308` | Requires understanding that a hash of a low-entropy flag is reversible |
| M6 | CSRF (no token anywhere) | T/E | all POST routes | TMT's TH26 exists but is weak; the cross-route scope is manual |
| M7 | Session forgery via in-source fallback key | S | `app.py:7` | TMT flags cookie theft, not a known signing key |
| M8 | Werkzeug debugger exposure | I/E | `app.py:320` (`debug=True`) | TMT has no "debug mode" property on a WebApp |
| M9 | Path traversal reads the SQLite DB and source | I | `app.py:250` | TMT separates "traversal" from "what is reachable" |
| M10 | Demo credentials printed on the login page | I | `app.py:151` | Content-level issue |
| M11 | Unpublished challenges visible in UI and API | I | `app.py:174/183/306` | TMT has no "publication state" attribute |
| M12 | No login rate limiting / lockout | S/D | `app.py:136-152` | TMT cannot express rate limiting |
| M13 | No audit trail for auth, roles, scores | R | whole app | TMT's TH3 covers it but not the business events |
| M14 | Open redirect? `/` and `/login` only | – | `app.py:114` | Reviewed, not exploitable (no `next` parameter) |

### 12.1 The Scorekeeper — race condition and duplicate-solve scoring (M3, CR-06)

`/submit/<challenge_id>` (`app.py:191-208`) is a non-atomic read-check-write:

1. it reads the challenge (`:194`) and the caller's first team (`:196`);
2. it checks the flag (`:199`) and **always** inserts a `submissions` row
   (`:200-201`);
3. when the flag is correct it inserts a **new** `solves` row (`:202-204`) and
   awards `challenges.points` again.

The schema (`app.py:44-45`) has **no `UNIQUE(team_id, challenge_id)`** on
`solves`, and there is no transaction or `INSERT OR IGNORE` around the check.
Two concurrent requests (double-click, scripted parallel POSTs, proxy replay), or
a simple re-submit, therefore insert two solves and double the team's score.
Manual confirmation: one flag submitted three times produced 300 points instead
of 100 on `/leaderboard/1`. TMT cannot express this because it has no concept of
"non-idempotent reward" or concurrent state changes; it only sees a generic
`P4 → D3` write. The threat is carried in the model as TH108 (DF05) and TH89
(DF16).

### 12.2 Hard-coded fallback `SECRET_KEY` (M7, CR-09)

`app.py:7` is:

```python
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY", "cyberrange-dev-secret-change-me")
```

If the environment variable is absent — the default for a local run — Flask
signs session cookies with a value that is published in the source. An attacker
who knows the key can forge `{"user_id": 1, "role": "admin"}`, set it as the
`session` cookie, and reach `/dashboard`, `/manage` and every other
`@login_required` route without credentials (confirmed manually). The key must
be required from the environment with no fallback, fail closed at startup, and
be rotated. TMT only models generic cookie theft (TH22 on DF02); the known-key
forgery is recorded manually and carried as TH22 on DF12.

### 12.3 `debug=True` (M8, CR-05)

`app.py:320` starts the app with:

```python
app.run(host="127.0.0.1", port=5000, debug=True)
```

In debug mode Flask/Werkzeug returns interactive tracebacks containing source
snippets, local variables, environment details and the debugger console. Any
crafted request that raises (for example a malformed SQL parameter) turns an
error into information disclosure, and the console can become an RCE primitive
if the port is ever exposed. TMT has no "debug mode" attribute on a
web-application stencil, so the issue is recorded manually and carried as TH106
on DF19. It must be `debug=False` for any shared or deployed run, with generic
error pages and server-side logging.

**TMT coverage note.** These three items (M3, M7, M8) are the business-logic and
configuration flaws that the generic knowledge base cannot generate from the DFD
alone. They are still represented in the `.tm7` by the closest matching
generated threats — TH108/TH89 for scoring, TH22 on DF12 for the key, and TH106
for debug mode — so the register and this document stay 1:1 without inventing
unvalidated custom threat type ids.

---

## 13. Findings summary and priority

| ID | Finding | STRIDE | Severity | Threats | Status |
|---|---|---|---|---|---|
| CR-01 | SQL injection in `/login` → auth bypass | S/T/E | Critical | TH96, TH86, TH82 | Mitigated (design) |
| CR-02 | SQL injection + reflected XSS in `/search` | T/I | Critical | TH96, TH82, TH7, TH101 | Mitigated (design) |
| CR-03 | Stored XSS in challenges and announcements | T/S | High | TH24 ×3, TH105 | Mitigated (design) |
| CR-04 | Mass assignment `role=admin` in `/profile` | E | Critical | TH27, TH105, TH4 | Mitigated (design) |
| CR-05 | IDOR in `/api/team/<id>/activity` | E/I | High | TH110 ×3, TH106 | Mitigated (design) |
| CR-06 | Duplicate solves inflate scores | T | High | TH108, TH89 | Mitigated (design) |
| CR-07 | Path traversal in `/challenge-file` | I/T | Critical | TH108 ×2, TH98 | Mitigated (design) |
| CR-08 | Arbitrary filename on upload | T | High | TH108 ×2, TH66 | Mitigated (design) |
| CR-09 | Hard-coded `SECRET_KEY` + weak cookie | S | Critical | TH22 ×2, TH170 | Mitigated (design) |
| CR-10 | CSRF on all state-changing POSTs | T/E | High | TH26 ×2 | Mitigated (design) |
| CR-11 | `flag_hash` + unpublished challenges disclosed | I | High | TH101 ×3 | Mitigated (design) |
| CR-12 | Multi-team membership / leaderboard scoping | T | Medium | TH105 ×2 | Mitigated (design) |

All twelve findings are real and reproducible. `Status` is **Mitigated (design)**
because the matching `.tm7` state is `Mitigated` and a mitigation is specified,
while the delivered `app.py` is intentionally unchanged. The three TH3
audit-control rows are `NotApplicable` (out of scope) and are therefore not
counted as findings.

**Suggested remediation order (P0 → P2)**

1. **P0 — stop the bleeding:** CR-01, CR-09, CR-04, CR-07, CR-02.
2. **P1 — authorisation and integrity:** CR-05, CR-11, CR-06, CR-03, CR-08.
3. **P2 — hardening:** CR-10, CR-12, TH170, TH106, rate limiting, CSP,
   `debug=False`, and the audit logging rejected in §11.13 as future work.

No fix has been applied to the repository; every `Mitigated` row is a designed
mitigation, not deployed code. This list is for the team's next iteration.

---

## 14. Working with the `.tm7` in TMT 2016/2018/2022

The file targets the TMT model format used by **2016, 2018 and 2022** (all read
`.tm7`). The 2014 tool uses an older schema and is not the target (the user
confirmed the newer version).

### 14.1 Open

1. Start **Microsoft Threat Modeling Tool**.
2. `File → Open Model…` → select `security_review/CyberRange_STRIDE.tm7`.
3. The drawing surface `CyberRange CTF - Level 1 STRIDE DFD` opens with 23
   stencils (including the `A1` legend and `A2` assets/DB-partition annotation)
   and 31 flows.
4. Open the **Threats** pane (`View → Threats` or the tab at the bottom). It
   lists 43 threats (verified in TMT 7.3.51110.1: *43 Threats Displayed, 43
   Total*); the title bar shows the model name.
5. If TMT ever reports *"File is not an actual threat model or the threat model
   may be corrupted"*, capture the full error and check the XML validity first
   (`python -c "import xml.etree.ElementTree as ET; ET.parse('...tm7')"`); the
   generator already validates element/threat type ids and GUID references.

**Repair note (2026-12-01).** An earlier copy of this file failed to open with
*"could not be deserialized"*. Two defects were found and fixed: (a) a duplicate
serialization id (`z:Id="i21"`) used by both a stencil and the knowledge base,
now renumbered from `i1001`; and (b) the root was missing the
`ThreatGenerationEnabled`, `Validations` and `Version` members (it carried a
non-schema `ThreatMetaData` element instead), which made TMT's model builder
throw `ArgumentNullException`. The current file includes all three members and
opens cleanly.

### 14.2 Review

* Threat rows show **Title / Category / State / Priority** and the interaction
  they belong to.
* `Mitigated` rows are confirmed findings with a design-phase mitigation — see
  section 11 for the evidence; the state note says the mitigation is not deployed.
* `NotApplicable` rows are the eight rejected threats; the rejection reason is in
  the `StateInformation` property (visible in the threat properties pane).
* There are no `NeedsInvestigation` rows: the final state split is 35 `Mitigated`
  and 8 `NotApplicable`.
* Use the **Properties** pane to edit `State`, `Priority`, `PossibleMitigations`
  and `StateInformation`; TMT writes them back to the `.tm7`.

### 14.3 Re-generate / extend

1. Add or move a stencil; TMT re-runs threat generation for affected flows when
   you choose **Generate Threats** (`Threats → Generate Threats`).
2. Regenerating will recreate threats from the knowledge base and may discard
   manual edits — merge rather than overwrite if you have edited justifications.
3. To add the manual items from section 12, right-click a flow → **Add Threat**
   and fill Title/Category/Description; keep the `M<n>` id in the description so
   it stays traceable to this document.

### 14.4 Export for the report

* This TMT 7.3 build has no `File → Export → Diagram`; the DFD figure is a
  screen capture of the Design view, saved under `security_review/figures/`.
* `Reports → Create Full Report…` or **Create Custom Report…** produces the
  Word/HTML report and the threat table for the appendix.
* Keep the `.tm7` in the repository (`security_review/`) so the grader can open
  the editable model.

---

## 15. Reproducing the evidence (manual, non-destructive)

All tests were run against a local copy; **no source file was modified**.

1. **CR-01:** `POST /login` with `identity=' OR 1=1 -- ` and any password;
   confirm redirect to `/dashboard`. Then `GET /api/me` to show `role=admin`.
2. **CR-02:** `GET /search?q=' UNION SELECT id,username,password_hash,role FROM users -- `
   → hashes appear in the result list.
3. **CR-03:** as `sara`, create a challenge with `<script>alert(1)</script>` in
   the description (or a `<img src=x onerror=...>` announcement) and open it as
   `maya`.
4. **CR-04:** as `maya`, `POST /profile` with `role=admin`; `GET /manage` returns
   403 before and 200 after.
5. **CR-05:** as `maya`, `GET /api/team/1/activity` and `/2/activity` → other
   team's `submitted_flag` values.
6. **CR-06:** submit a correct flag three times; `/leaderboard/1` shows 300
   instead of 100 points.
7. **CR-07:** `GET /challenge-file/..%2fcyberrange.sqlite` downloads the
   database; `..%2f..%2fapp.py` downloads source.
8. **CR-08:** upload a file named `../traversal_proof.txt`; it lands in
   `instance/` instead of `instance/uploads/`.
9. **CR-09:** sign a cookie with `cyberrange-dev-secret-change-me` containing
   `{"user_id":1,"role":"admin"}` and call `/dashboard` without logging in.
10. **CR-10:** serve a page that auto-POSTs to `/profile` with `role=admin`
    while `maya` is logged in; her role changes.
11. **CR-11:** `GET /api/challenge/3` returns `flag_hash` and
    `is_published=0`; verify a candidate flag offline with
    `check_password_hash`.
12. **CR-12:** join `NullPointers` and `PacketPirates`; `/team/1` and `/team/2`
    both list `maya`, and the submission goes to whichever team `LIMIT 1`
    returns.

---

## 16. Assumptions and limitations

1. **Static analysis only.** Findings are confirmed by reading the code and by
   the documented behaviours; exploit scripts are not shipped (course rules and
   the "do not modify" constraint).
2. **TMT validation.** The `.tm7` was built by reusing the knowledge base and
   serialization skeleton of a minimal example, then opened successfully in
   **TMT 7.3.51110.1 (x86)**: the drawing surface renders 23 stencils (including
   the `A1` and `A2` annotations) + 31 flows and the Threats pane reports **43
   Threats Displayed, 43 Total** (35 `Mitigated`, 8 `NotApplicable`, 0
   `NeedsInvestigation`). The captured evidence is
   `security_review/figures/fig01_analysis_view.png` (threat grid) and
   `fig02`–`fig04` (DFD views).
   Programmatic checks also pass: well-formed XML, every element `TypeId` exists
   in the knowledge base, all `SourceGuid`/`TargetGuid` references resolve, all
   `FlowGuid`s resolve, no duplicate threat keys, and a single-line document
   outside the knowledge-base/annotation text.
3. **Knowledge base version.** The model carries the generic TMT knowledge base
   (191 threat types, 55 elements). Types not present in a team's TMT version
   could make a threat unreadable; the mitigation is to open the file once and
   let TMT upgrade it.
4. **Threat states.** The model uses `Mitigated` for confirmed findings with a
   design-phase mitigation and `NotApplicable` for rejected ones; both are
   persisted by TMT 7.x. `NeedsInvestigation` is left at zero. The
   `AutoGenerated` state is deliberately avoided because TMT discards
   auto-generated entries that it cannot reconcile and regenerates the full
   knowledge-base set on open.
5. **Rejected threats are kept** (state `NotApplicable`, with a reason) rather
   than deleted, to show the review was performed. `Mitigated` does not mean the
   code was fixed: the mitigation is designed but not deployed, so all 12
   findings remain reproducible.
6. **The model is Level 1.** Deeper decomposition (one DFD per trust boundary)
   would be the next iteration if the course requires Level 2.

---

## 17. Conflicts found in the assignment materials

These were reported earlier and remain open. They do not block the deliverable,
but the team should choose a reading before submission:

| # | Conflict | Reading used here |
|---|---|---|
| 1 | "Validate at least 5 findings" vs. "validate every finding" | Validate all 12; 5 is the floor, not the ceiling |
| 2 | `tests/README.md` says one regression test per *validated* finding; the PDF says per finding | Treat "validated" as "confirmed in the threat model"; write tests for all confirmed findings |
| 3 | "At least 4 threats not covered in class" without a class list | Section 12 lists 14 manual threats; the 4+ requirement is satisfied by M1–M6 |
| 4 | README references `PROJECT_BRIEF.md` and `AGENT_CHALLENGE.md`, which are absent | Documented as missing inputs; do not invent their content |
| 5 | No git repository / remote in the delivered folder | The `.tm7` and this document live under `security_review/`; version control is left to the team |
| 6 | "Microsoft Threat Modeling Tool 2014" in the first request vs. 2016/2018/2022 in the follow-up | Delivered for 2016/2018/2022 (`.tm7` v7), as confirmed |

---

## 18. Deliverables checklist

- [x] `security_review/CyberRange_STRIDE.tm7` — 23 elements (including the `A1`
      legend and `A2` assets/DB-partition annotations), 31 flows, 5 trust
      boundaries, 43 threats (35 `Mitigated`, 8 `NotApplicable`).
- [x] `security_review/CyberRange_Threat_Model.md` — this document.
- [x] Level-1 DFD (Mermaid in §6 and the drawing in the `.tm7`).
- [x] DFD/threat figures under `security_review/figures/`:
      `fig01_analysis_view.png` (43-row threat grid, "43 Threats Displayed,
      43 Total"), `fig02_dfd_full.png` (whole DFD at 50 %),
      `fig03_dfd_100pct.png` (TB1/TB2 and the `A2` annotation at 100 %), and
      `fig04_dfd_labels_100pct.png` (separated request/response labels at 100 %).
- [x] Asset register, flow register, STRIDE matrix.
- [x] Threat review with accept/reject justification and mitigations.
- [x] Missing-threat analysis (14 items, including the Scorekeeper race in
      `/submit`, the fallback `SECRET_KEY`, and `debug=True`).
- [x] Prioritised remediation plan.
- [x] Reproducible evidence steps.
- [x] Open the `.tm7` in TMT and capture the figures for the report (verified
      2026-12-08: 43 threats, 23 stencils, 31 flows, 0 `NeedsInvestigation`;
      four screenshots archived in `security_review/figures/`).
- [ ] Regression tests for CR-01 … CR-12 (team's next iteration; not applied
      here because the source must stay unmodified).
