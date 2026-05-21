import os
from flask import Flask, render_template, request, redirect, session
from werkzeug.security import generate_password_hash, check_password_hash
import sqlite3
import random
import smtplib
from email.message import EmailMessage

app = Flask(__name__)
app.secret_key = "change-this-secret-key"


# بيانات إيميل الإرسال
# مهم: استخدم App Password من Gmail، وليس كلمة مرور حسابك العادية
SENDER_EMAIL = os.environ.get("SENDER_EMAIL")
SENDER_APP_PASSWORD = os.environ.get("SENDER_APP_PASSWORD")


def get_db_connection():
    conn = sqlite3.connect("users.db", timeout=10)
    conn.row_factory = sqlite3.Row
    return conn


def create_users_table():
    conn = get_db_connection()
    conn.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL
        )
    """)
    conn.commit()
    conn.close()


def send_verification_email(to_email, code):
    msg = EmailMessage()
    msg["Subject"] = "رمز التحقق الثنائي"
   msg["From"] = f"test <{SENDER_EMAIL}>"
    msg["To"] = to_email

    msg.set_content(f"""
مرحبًا،

رمز التحقق الخاص بك هو:

{code}

الرمز صالح للاستخدام مرة واحدة فقط.

إذا لم تطلب هذا الرمز، يمكنك تجاهل هذه الرسالة.
""")

    with smtplib.SMTP_SSL("smtp.gmail.com", 465) as smtp:
        smtp.login(SENDER_EMAIL, SENDER_APP_PASSWORD)
        smtp.send_message(msg)


create_users_table()


@app.route("/")
def home():
    return render_template("indx.html")


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        email = request.form.get("email")
        password = request.form.get("password")

        if not email or not password:
            return render_template(
                "register.html",
                message="يرجى إدخال البريد الإلكتروني وكلمة المرور"
            )

        hashed_password = generate_password_hash(password)

        try:
            conn = get_db_connection()
            conn.execute(
                "INSERT INTO users (email, password) VALUES (?, ?)",
                (email, hashed_password)
            )
            conn.commit()
            conn.close()

            return render_template(
                "indx.html",
                message_success="تم إنشاء الحساب بنجاح، يمكنك تسجيل الدخول الآن"
            )

        except sqlite3.IntegrityError:
            return render_template(
                "register.html",
                message="هذا البريد الإلكتروني مسجل مسبقًا"
            )

    return render_template("register.html")


@app.route("/login", methods=["POST"])
def login():
    email = request.form.get("email")
    password = request.form.get("password")

    conn = get_db_connection()
    user = conn.execute(
        "SELECT * FROM users WHERE email = ?",
        (email,)
    ).fetchone()
    conn.close()

    if user and check_password_hash(user["password"], password):
        code = str(random.randint(100000, 999999))

        session["email"] = email
        session["code"] = code
        session["logged_in"] = False

        try:
            send_verification_email(email, code)
        except Exception as e:
            return render_template(
                "indx.html",
                message="حدث خطأ أثناء إرسال رمز التحقق إلى الإيميل. تأكد من إعدادات البريد."
            )

        return redirect("/verify")

    return render_template(
        "indx.html",
        message="البريد الإلكتروني أو كلمة المرور غير صحيحة"
    )


@app.route("/verify", methods=["GET", "POST"])
def verify():
    if "email" not in session:
        return redirect("/")

    if request.method == "POST":
        entered_code = request.form.get("code")

        if entered_code == session.get("code"):
            session.pop("code", None)
            session["logged_in"] = True
            return redirect("/dashboard")

        return render_template(
            "verify.html",
            email=session.get("email"),
            message="رمز التحقق غير صحيح"
        )

    return render_template("verify.html", email=session.get("email"))


@app.route("/dashboard")
def dashboard():
    if "email" not in session or not session.get("logged_in"):
        return redirect("/")

    return render_template("dashboard.html", email=session.get("email"))


@app.route("/logout")
def logout():
    session.clear()
    return redirect("/")


if __name__ == "__main__":
    app.run(debug=True)
