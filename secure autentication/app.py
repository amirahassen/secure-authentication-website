

from flask import Flask, render_template, redirect, url_for, request, flash, session
from flask_sqlalchemy import SQLAlchemy
from flask_login import LoginManager, UserMixin, login_user, login_required, logout_user
from flask_bcrypt import Bcrypt
import random
import time
import re

app = Flask(__name__)

# ================= CONFIG =================
app.config['SECRET_KEY'] = 'my_super_secret_key_2026_secure'
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///users.db'

db = SQLAlchemy(app)
bcrypt = Bcrypt(app)

login_manager = LoginManager(app)
login_manager.login_view = 'login'


# ================= PASSWORD CHECK =================
def is_strong_password(password):
    if len(password) < 8:
        return False, "Password must be at least 8 characters"
    if not re.search(r"[A-Z]", password):
        return False, "Password must include uppercase letter"
    if not re.search(r"[a-z]", password):
        return False, "Password must include lowercase letter"
    if not re.search(r"[0-9]", password):
        return False, "Password must include number"
    return True, "Strong password"


# ================= USER MODEL =================
class User(db.Model, UserMixin):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(100), unique=True, nullable=False)
    email = db.Column(db.String(120), unique=True, nullable=False)
    password = db.Column(db.String(200), nullable=False)
    is_verified = db.Column(db.Boolean, default=False)


@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))


# ================= REGISTER =================
@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':

        username = request.form['username']
        email = request.form['email']
        raw_password = request.form['password']

        valid, message = is_strong_password(raw_password)
        if not valid:
            flash(message, "error")
            return redirect(url_for('register'))

        existing_user = User.query.filter(
            (User.username == username) | (User.email == email)
        ).first()

        if existing_user:
            flash("User already exists", "error")
            return redirect(url_for('register'))

        hashed = bcrypt.generate_password_hash(raw_password).decode('utf-8')

        new_user = User(username=username, email=email, password=hashed)
        db.session.add(new_user)
        db.session.commit()

        code = str(random.randint(1000, 9999))
        session['verify_code'] = code
        session['user_email'] = email

        print("Verification Code:", code)

        return redirect(url_for('verify'))

    return render_template('register.html')


# ================= VERIFY =================
@app.route('/verify', methods=['GET', 'POST'])
def verify():

    if 'verify_code' not in session or 'user_email' not in session:
        flash("Session expired. Please login again.", "warning")
        return redirect(url_for('login'))

    if request.method == 'POST':

        code = request.form.get('code')

        if code == session.get('verify_code'):

            user = User.query.filter_by(email=session.get('user_email')).first()

            if user:
                user.is_verified = True
                db.session.commit()

            session.pop('verify_code', None)
            session.pop('user_email', None)

            flash("Account verified successfully", "success")
            return redirect(url_for('login'))

        flash("Invalid verification code", "error")

    return render_template('verify.html')


# ================= LOGIN =================
@app.route('/', methods=['GET', 'POST'])
@app.route('/login', methods=['GET', 'POST'])
def login():

    # 🚨 FIX: remove duplicate flash here
    if 'block_time' in session and time.time() < session['block_time']:
        return render_template('login.html')

    if request.method == 'POST':

        session['attempts'] = session.get('attempts', 0)

        user = User.query.filter_by(username=request.form['username']).first()

        if user and bcrypt.check_password_hash(user.password, request.form['password']):

            if not user.is_verified:
                code = str(random.randint(1000, 9999))
                session['verify_code'] = code
                session['user_email'] = user.email

                print("NEW Verification Code:", code)

                flash("Please verify your account first. New code sent.", "info")
                return redirect(url_for('verify'))

            session['attempts'] = 0

            otp = str(random.randint(100000, 999999))
            session['otp'] = otp
            session['user_id'] = user.id

            print("LOGIN OTP:", otp)

            return redirect(url_for('otp'))

        else:
            session['attempts'] += 1

            if session['attempts'] >= 3:
                session['block_time'] = time.time() + 60
                session['attempts'] = 0  # small fix

                flash("Too many failed attempts. Try again later.", "warning")
                return redirect(url_for('login'))

            flash(f"Invalid credentials ({session['attempts']}/3)", "error")

    return render_template('login.html')


# ================= OTP =================
@app.route('/otp', methods=['GET', 'POST'])
def otp():

    if 'otp' not in session or 'user_id' not in session:
        flash("Session expired. Please login again.", "warning")
        return redirect(url_for('login'))

    if request.method == 'POST':

        user_otp = request.form.get('otp')

        if user_otp == session.get('otp'):

            user = User.query.get(session.get('user_id'))
            if user:
                login_user(user)

            session.pop('otp', None)
            session.pop('user_id', None)

            flash("Login successful", "success")
            return redirect(url_for('dashboard'))

        flash("Invalid OTP", "error")

    return render_template('otp.html')


# ================= DASHBOARD =================
@app.route('/dashboard')
@login_required
def dashboard():
    return render_template('dashboard.html')


# ================= LOGOUT =================
@app.route('/logout')
@login_required
def logout():
    logout_user()
    return redirect(url_for('login'))


# ================= FORGOT PASSWORD =================
@app.route('/forgot-password', methods=['GET', 'POST'])
def forgot_password():

    if request.method == 'POST':

        email = request.form['email']
        user = User.query.filter_by(email=email).first()

        if not user:
            flash("Email not found", "error")
            return redirect(url_for('forgot_password'))

        otp = str(random.randint(100000, 999999))
        session['reset_otp'] = otp
        session['reset_email'] = email

        print("RESET OTP:", otp)

        flash("OTP sent (check console)", "info")
        return redirect(url_for('reset_verify'))

    return render_template('forgot_password.html')


# ================= RESET VERIFY =================
@app.route('/reset-verify', methods=['GET', 'POST'])
def reset_verify():

    if 'reset_otp' not in session:
        flash("Session expired. Try again.", "warning")
        return redirect(url_for('forgot_password'))

    if request.method == 'POST':

        otp = request.form.get('otp')

        if otp == session.get('reset_otp'):
            flash("OTP verified", "success")
            return redirect(url_for('reset_password'))

        flash("Invalid OTP", "error")

    return render_template('reset_verify.html')


# ================= RESET PASSWORD =================
@app.route('/reset-password', methods=['GET', 'POST'])
def reset_password():

    if 'reset_email' not in session:
        flash("Session expired.", "warning")
        return redirect(url_for('forgot_password'))

    if request.method == 'POST':

        new_password = request.form['password']

        valid, message = is_strong_password(new_password)
        if not valid:
            flash(message, "error")
            return redirect(url_for('reset_password'))

        user = User.query.filter_by(email=session.get('reset_email')).first()

        if user:
            user.password = bcrypt.generate_password_hash(new_password).decode('utf-8')
            db.session.commit()

            session.pop('reset_otp', None)
            session.pop('reset_email', None)

            flash("Password reset successful", "success")
            return redirect(url_for('login'))

        flash("User not found", "error")

    return render_template('reset_password.html')


# ================= RUN APP =================
if __name__ == "__main__":
    with app.app_context():
        db.create_all()

    app.run(host='0.0.0.0', port=5000, debug=True)