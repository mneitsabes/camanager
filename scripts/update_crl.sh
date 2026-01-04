#!/bin/bash

# === Configuration ===
MAIL_TO="you@domain.tld"

SSH_KEY="/home/user/.ssh/crl"
LOCAL_FILE="/home/crl.pem"
REMOTE_USER="crlupdate"
REMOTE_HOST="crl_remote_host"
REMOTE_PATH="www"

# === Send error email function ===
send_error_mail() {
    local SUBJECT="$1"
    local MESSAGE="$2"

    {
        echo "To: ${MAIL_TO}"
        echo "Subject: ${SUBJECT}"
        echo
        echo "${MESSAGE}"
    } | msmtp $MAIL_TO
}

# === Step 1: Generate CRL ===
cd /home/user

camanager crl
RET_CODE=$?

if [ $RET_CODE -ne 0 ]; then
    send_error_mail \
        "[ERROR] camanager crl failed" \
        "The command 'camanager crl' failed with exit code ${RET_CODE}."

    exit 1
fi

# === Step 2: Copy CRL using SFTP ===
sftp -i "${SSH_KEY}" "${REMOTE_USER}@${REMOTE_HOST}:${REMOTE_PATH}" <<< $'put crl.pem'
RET_CODE=$?

if [ $RET_CODE -ne 0 ]; then
    send_error_mail \
        "[ERROR] SCP CRL upload failed" \
        "The SCP transfer to ${REMOTE_HOST} failed with exit code ${RET_CODE}."

    exit 2
fi

exit 0
