import smtplib
from email.mime.text import MIMEText

email = "ssh.alert.project@gmail.com"
password = "bjhovlzjtjflptfd"

msg = MIMEText("SSH Dashboard Email Test")
msg["Subject"] = "TEST ALERT"
msg["From"] = email
msg["To"] = email

server = smtplib.SMTP_SSL("smtp.gmail.com", 465)

server.login(email, password)

server.send_message(msg)

server.quit()

print("EMAIL SENT SUCCESSFULLY")