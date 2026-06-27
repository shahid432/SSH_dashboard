import smtplib
import subprocess
import sys
from email.mime.text import MIMEText

subject = sys.argv[1]
message = sys.argv[2]

try:

    email = subprocess.check_output(
        'source config.sh && echo $EMAIL',
        shell=True,
        executable="/bin/bash"
    ).decode().strip()

    password = subprocess.check_output(
        'source config.sh && echo $EMAIL_PASSWORD',
        shell=True,
        executable="/bin/bash"
    ).decode().strip()

except Exception as e:

    print("CONFIG ERROR")
    print(e)
    exit()

msg = MIMEText(message)

msg["Subject"] = subject
msg["From"] = email
msg["To"] = email

try:

    server = smtplib.SMTP_SSL(
        "smtp.gmail.com",
        465,
        timeout=10
    )

    server.login(email, password)

    server.send_message(msg)

    server.quit()

    print("EMAIL SENT")

except Exception as e:

    print("EMAIL FAILED")
    print(e)