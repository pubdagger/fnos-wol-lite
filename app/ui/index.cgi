#!/bin/bash

# index.cgi — wol-lite CGI 入口
#   1. 服务静态文件 (HTML/CSS/JS/图片)
#   2. 将 /api/ 请求反向代理到 127.0.0.1 的 Go/Python 后端

BASE_PATH="/var/apps/wol-lite/target/ui"

MANIFEST_FILE="/var/apps/wol-lite/manifest"
BACKEND_PORT="58101"
if [ -f "$MANIFEST_FILE" ]; then
    _port=$(grep -E '^service_port\s*=' "$MANIFEST_FILE" | awk -F '=' '{print $2}' | tr -d ' ' | tr -d '\r')
    if [ -n "$_port" ]; then
        BACKEND_PORT="$_port"
    fi
fi
BACKEND_URL="http://127.0.0.1:${BACKEND_PORT}"

# ========== 解析请求路径 ==========
URI_NO_QUERY="${REQUEST_URI%%\?*}"

REL_PATH="/"
case "$URI_NO_QUERY" in
    *index.cgi*)
        REL_PATH="${URI_NO_QUERY#*index.cgi}"
        ;;
esac

if [ -z "$REL_PATH" ] || [ "$REL_PATH" = "/" ]; then
    REL_PATH="/index.html"
fi

# ========== API 代理 ==========

if echo "$REL_PATH" | grep -q '^/api/'; then
    TARGET_URL="${BACKEND_URL}${REL_PATH}"
    if [ -n "$QUERY_STRING" ]; then
        TARGET_URL="${TARGET_URL}?${QUERY_STRING}"
    fi

    if [ "$REQUEST_METHOD" = "POST" ] || [ "$REQUEST_METHOD" = "PUT" ]; then
        if [ -n "$CONTENT_LENGTH" ] && [ "$CONTENT_LENGTH" -gt 0 ] 2>/dev/null; then
            POST_DATA=$(dd bs=1 count="$CONTENT_LENGTH" 2>/dev/null)
        fi
        RESPONSE=$(curl -s -w "\n%{http_code}" -X "$REQUEST_METHOD" \
            -H "Content-Type: ${CONTENT_TYPE:-application/json}" \
            -d "$POST_DATA" \
            "$TARGET_URL" 2>/dev/null)
    else
        RESPONSE=$(curl -s -w "\n%{http_code}" -X GET "$TARGET_URL" 2>/dev/null)
    fi

    HTTP_CODE=$(echo "$RESPONSE" | tail -n 1)
    BODY=$(echo "$RESPONSE" | sed '$d')

    echo "Status: $HTTP_CODE"
    echo "Content-Type: application/json; charset=utf-8"
    echo ""
    echo "$BODY"
    exit 0
fi

# ========== 静态文件服务 ==========

TARGET_FILE="${BASE_PATH}${REL_PATH}"

if echo "$TARGET_FILE" | grep -q '\.\.'; then
    echo "Status: 400 Bad Request"
    echo "Content-Type: text/plain; charset=utf-8"
    echo ""
    echo "Bad Request"
    exit 0
fi

if [ ! -f "$TARGET_FILE" ]; then
    echo "Status: 404 Not Found"
    echo "Content-Type: text/plain; charset=utf-8"
    echo ""
    echo "404 Not Found: ${REL_PATH}"
    exit 0
fi

ext="${TARGET_FILE##*.}"
case "$ext" in
    html|htm)
        mime="text/html; charset=utf-8"
        ;;
    css)
        mime="text/css; charset=utf-8"
        ;;
    js)
        mime="application/javascript; charset=utf-8"
        ;;
    json)
        mime="application/json; charset=utf-8"
        ;;
    jpg|jpeg)
        mime="image/jpeg"
        ;;
    png)
        mime="image/png"
        ;;
    gif)
        mime="image/gif"
        ;;
    svg)
        mime="image/svg+xml"
        ;;
    ico)
        mime="image/x-icon"
        ;;
    *)
        mime="application/octet-stream"
        ;;
esac

echo "Content-Type: $mime"
echo ""

cat "$TARGET_FILE"
