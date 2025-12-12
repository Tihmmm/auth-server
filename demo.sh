#!/bin/bash

SERVER_URL="${1:-http://127.0.0.1:8080}"

echo "Starting brute force attack..."

attempt_login() {
    local username="$1"
    local password="$2"
    local attempt_num="$3"
    
    response=$(curl -s -w "\n%{http_code}" -X POST "$SERVER_URL/api/auth/login" \
        -H "Content-Type: application/json" \
        -H "User-Agent: BruteForceSimulator/1.0" \
        -d "{\"username\": \"$username\", \"password\": \"$password\"}")
    
    body=$(echo "$response" | head -n -1)
    http_code=$(echo "$response" | tail -n 1)
    
    if [ "$http_code" == "200" ]; then
        echo -e "$[Attempt $attempt_num] SUCCESS (HTTP $http_code)$"
        echo "\tResponse: $body" | head -c 100
        echo "..."
    elif [ "$http_code" == "429" ]; then
        echo -e "$[Attempt $attempt_num] LOCKED/RATE LIMITED (HTTP $http_code)$"
        retry_after=$(echo "$body" | grep -o '"retry_after":[0-9]*' | cut -d':' -f2)
        echo "\tAccount locked. Retry after: ${retry_after}s"
    else
        echo -e "$[Attempt $attempt_num] FAILED (HTTP $http_code)$"
        echo "\tResponse: $body"
    fi
}

echo "Test 1: Valid login"
attempt_login "admin" "admin_secure_password_123!" "1"


echo -e "\nTest 2: Brute force with multiple wrong passwords"
wrong_passwords=(
    "password123"
    "admin123"
    "letmein"
    "qwerty123"
    "admin"
    "password"
    "123456"
    "admin@123"
)

for i in "${!wrong_passwords[@]}"; do
    attempt_num=$((i + 1))
    echo -e "\nAttempt $attempt_num"
    attempt_login "admin" "${wrong_passwords[$i]}" "$attempt_num"
    sleep 0.5
done

echo -e "\nTest 3: Attempt after lockout (should be rejected)"
attempt_login "admin" "admin_secure_password_123!" "post-lockout"

echo -e "\nTest 4: Check protection status"
echo "GET $SERVER_URL/api/auth/status"
curl -s "$SERVER_URL/api/auth/status" | python3 -m json.tool 2>/dev/null || curl -s "$SERVER_URL/api/auth/status"

echo "\n\nTest 5: Generate Security Report"
curl -s "$SERVER_URL/api/report"

echo -e "checkout logs/security.log\n"
