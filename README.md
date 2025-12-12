### Auth server
An application to demonstrate brute force protection with incident logging.

### Endpoints

| Method | Path               | Description                   |
|--------|--------------------|-------------------------------|
| POST   | `/api/auth/login`  | User auth                     |
| GET    | `/api/auth/status` | Brute force protection status |
| GET    | `/api/report`      | Incident report generation    |
| GET    | `/health`          | Healthcheck                   |

### Build and run

```bash
git clone https://github.com/Tihmmm/auth-server.git
cd auth-server
cargo build --release
cargo run --release
```
Server should run on `http://127.0.0.1:8080`

#### Demo users

| Username | Password                   |
|----------|----------------------------|
| admin    | admin_secure_password_123! |
| user1    | user1_password_456!        |
| analyst  | analyst_pass_789!          |

#### To see incident logs:

```bash
cat logs/security.log | jq .
curl http://127.0.0.1:8080/api/report
```

To generate an incident run `demo.sh`
