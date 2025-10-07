from flask import Flask, render_template, request, redirect, url_for, session, make_response, flash
import random
import string
import os
import base64
from cryptography.fernet import Fernet
from flask_session import Session
from email_validator import validate_email, EmailNotValidError

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY") or os.urandom(24)
app.config["SESSION_TYPE"] = "filesystem"
Session(app)

# Simple in-memory store for users, OTP, and device tokens
db = {
    'users': {},   # email: {'password': ..., 'device_tokens': set([...])}
    'otps': {},    # email: current_pending_otp
}
# Encryption key for device tokens
token_key = Fernet.generate_key()
fernet = Fernet(token_key)

def send_otp(email, otp):
    # For demo: print to console
    print(f"OTP for {email}: {otp}")
    # You can integrate real email service here

def make_device_token(email):
    token_bytes = f"{email}|{os.urandom(6)}".encode()
    encrypted = fernet.encrypt(token_bytes)
    return base64.urlsafe_b64encode(encrypted).decode()

def verify_device_token(email, tok):
    try:
        decrypted = fernet.decrypt(base64.urlsafe_b64decode(tok.encode()))
        user, _ = decrypted.decode().split("|", 1)
        return user == email
    except Exception:
        return False

@app.route('/')
def index():
    user = session.get('user')
    return render_template('index.html', user=user)

@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        email = request.form['email'].strip().lower()
        password = request.form['password']
        try:
            validate_email(email)
        except EmailNotValidError:
            flash('Invalid email address.')
            return render_template('register.html')
        if email in db['users']:
            flash('Email already registered!')
            return render_template('register.html')
        db['users'][email] = {'password': password, 'device_tokens': set()}
        flash('Registration successful! You can now login.')
        return redirect(url_for('login'))
    return render_template('register.html')

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        email = request.form['email'].strip().lower()
        password = request.form['password']
        user = db['users'].get(email)
        if not user or user['password'] != password:
            flash('Invalid username or password!')
            return render_template('login.html')
        # Password is correct, generate OTP
        otp = ''.join(random.choices(string.digits, k=6))
        db['otps'][email] = otp
        send_otp(email, otp)
        session['pending_user'] = email
        return redirect(url_for('otp'))
    return render_template('login.html')

@app.route('/otp', methods=['GET', 'POST'])
def otp():
    email = session.get('pending_user')
    if not email:
        return redirect(url_for('login'))
    if request.method == 'POST':
        otp_input = request.form['otp']
        if db['otps'].get(email) == otp_input:
            # Success: log in, issue device token cookie
            token = make_device_token(email)
            db['users'][email]['device_tokens'].add(token)
            resp = make_response(redirect(url_for('dashboard')))
            resp.set_cookie('device_token', token, max_age=60*60*24*7, httponly=True)
            session['user'] = email
            db['otps'].pop(email, None)
            flash('OTP verified: Login successful!')
            return resp
        else:
            flash('Incorrect OTP! Try again.')
    return render_template('otp.html', email=email)

@app.route('/dashboard')
def dashboard():
    user = session.get('user')
    if not user:
        return redirect(url_for('login'))
    token = request.cookies.get('device_token')
    ok = False
    if token:
        if token in db['users'][user]['device_tokens'] and verify_device_token(user, token):
            ok = True
    return render_template('dashboard.html', user=user, device_ok=ok)

@app.route('/logout')
def logout():
    session.pop('user', None)
    session.pop('pending_user', None)
    flash('Logged out!')
    return redirect(url_for('index'))

if __name__ == '__main__':
    app.run(debug=True)
