from flask import Flask, render_template, request, redirect, url_for, send_file, session, flash
import sqlite3
import os
import re
from functools import wraps
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename

app = Flask(__name__)
app.secret_key = os.urandom(24)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
UPLOAD_FOLDER = os.path.join(BASE_DIR, 'uploads')
os.makedirs(UPLOAD_FOLDER, exist_ok=True)

# CRITICAL: Use absolute path for database
DB_PATH = os.path.join(BASE_DIR, 'users.db')

# File upload settings
ALLOWED_EXTENSIONS = {'txt', 'pdf', 'png', 'jpg', 'jpeg', 'gif', 'doc', 'docx'}
MAX_FILE_SIZE = 16 * 1024 * 1024

# ==================== VALIDATION FUNCTIONS ====================

def validate_username(username):
    if not username or not username.strip():
        return False, "Username is required"
    username = username.strip()
    if len(username) < 3:
        return False, "Username must be at least 3 characters"
    if len(username) > 50:
        return False, "Username must not exceed 50 characters"
    if not re.match(r'^[a-zA-Z0-9_-]+$', username):
        return False, "Username can only contain letters, numbers, hyphens, and underscores"
    return True, None

def validate_password(password):
    if not password:
        return False, "Password is required"
    if len(password) < 8:
        return False, "Password must be at least 8 characters"
    if not re.search(r'[A-Z]', password):
        return False, "Password must contain at least one uppercase letter"
    if not re.search(r'[a-z]', password):
        return False, "Password must contain at least one lowercase letter"
    if not re.search(r'[0-9]', password):
        return False, "Password must contain at least one number"
    return True, None

def validate_email(email):
    if not email or not email.strip():
        return False, "Email is required"
    email = email.strip()
    if len(email) > 100:
        return False, "Email must not exceed 100 characters"
    email_regex = r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$'
    if not re.match(email_regex, email):
        return False, "Please enter a valid email address"
    return True, None

def validate_name(name, field_name="Name"):
    if not name or not name.strip():
        return False, f"{field_name} is required"
    name = name.strip()
    if len(name) > 50:
        return False, f"{field_name} must not exceed 50 characters"
    if not re.match(r"^[a-zA-Z\s'-]+$", name):
        return False, f"{field_name} can only contain letters, spaces, hyphens, and apostrophes"
    return True, None

def validate_address(address):
    if not address or not address.strip():
        return False, "Address is required"
    address = address.strip()
    if len(address) < 5:
        return False, "Address must be at least 5 characters"
    if len(address) > 200:
        return False, "Address must not exceed 200 characters"
    return True, None

def sanitize_input(text):
    if text is None:
        return None
    return text.strip()

def allowed_file(filename):
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS

def verify_password(stored_password, provided_password):
    """
    CRITICAL: Handles both plain-text and hashed passwords
    This allows login to work with existing users
    """
    if not stored_password or not provided_password:
        return False
    
    # Check if password is hashed
    if (stored_password.startswith('pbkdf2:') or 
        stored_password.startswith('scrypt:') or 
        stored_password.startswith('bcrypt:')):
        # It's hashed - use check_password_hash
        return check_password_hash(stored_password, provided_password)
    else:
        # It's plain-text - do direct comparison
        return stored_password == provided_password

# ==================== DECORATORS ====================

def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'username' not in session:
            flash('Please log in to access this page', 'error')
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated_function

# ==================== ROUTES ====================

@app.route('/')
def index():
    if 'username' in session:
        return redirect(url_for('profile', username=session['username']))
    return redirect(url_for('login'))

@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = sanitize_input(request.form.get('username'))
        password = request.form.get('password')
        firstname = sanitize_input(request.form.get('firstname'))
        lastname = sanitize_input(request.form.get('lastname'))
        email = sanitize_input(request.form.get('email'))
        address = sanitize_input(request.form.get('address'))
        
        # Validate all fields
        is_valid, error = validate_username(username)
        if not is_valid:
            return render_template('register.html', error=error)
        
        is_valid, error = validate_password(password)
        if not is_valid:
            return render_template('register.html', error=error)
        
        is_valid, error = validate_name(firstname, "First name")
        if not is_valid:
            return render_template('register.html', error=error)
        
        is_valid, error = validate_name(lastname, "Last name")
        if not is_valid:
            return render_template('register.html', error=error)
        
        is_valid, error = validate_email(email)
        if not is_valid:
            return render_template('register.html', error=error)
        
        is_valid, error = validate_address(address)
        if not is_valid:
            return render_template('register.html', error=error)
        
        try:
            # CRITICAL: Use DB_PATH, not 'users.db'
            conn = sqlite3.connect(DB_PATH)
            c = conn.cursor()
            
            # Check if username exists
            c.execute("SELECT * FROM users WHERE username=?", (username,))
            if c.fetchone():
                conn.close()
                return render_template('register.html', error='Username already exists')
            
            # Check if email exists
            c.execute("SELECT * FROM users WHERE email=?", (email,))
            if c.fetchone():
                conn.close()
                return render_template('register.html', error='Email already registered')
            
            # Hash password for NEW users
            hashed_password = generate_password_hash(password)
            
            # Insert user
            c.execute(
                "INSERT INTO users (username, password, firstname, lastname, email, address) VALUES (?, ?, ?, ?, ?, ?)",
                (username, hashed_password, firstname, lastname, email, address)
            )
            conn.commit()
            conn.close()
            
            flash('Registration successful! Please log in.', 'success')
            return redirect(url_for('login'))
            
        except Exception as e:
            app.logger.error(f"Registration error: {str(e)}")
            return render_template('register.html', error='An error occurred. Please try again.')
    
    return render_template('register.html')

@app.route('/login', methods=['GET', 'POST'])
def login():
    if 'username' in session:
        return redirect(url_for('profile', username=session['username']))
    
    if request.method == 'POST':
        username = sanitize_input(request.form.get('username',))
        password = request.form.get('password')
        
        # Basic validation
        if not username:
            return render_template('login.html', error='Username is required')
        
        if not password:
            return render_template('login.html', error='Password is required')
        
        try:
            # CRITICAL: Use DB_PATH, not 'users.db'
            conn = sqlite3.connect(DB_PATH)
            c = conn.cursor()
            c.execute("SELECT * FROM users WHERE username=?", (username,))
            user = c.fetchone()
            conn.close()
            
            if user:
                # user[2] is the password column
                app.logger.info(f"Login attempt - User: {username}, DB Password: '{user[2]}', Input Password: '{password}'")
                app.logger.info(f"Password match result: {verify_password(user[2], password)}")
                if verify_password(user[2], password):
                    session['username'] = username
                    session['user_id'] = user[0]
                    flash('Login successful!', 'success')
                    return redirect(url_for('profile', username=username))
                else:
                    app.logger.info(f"Password mismatch for user: {username}")
                    return render_template('login.html', error='Invalid username or password')
            else:
                app.logger.info(f"User not found: {username}")
                return render_template('login.html', error='Invalid username or password')
                
        except Exception as e:
            app.logger.error(f"Login error: {str(e)}")
            return render_template('login.html', error='An error occurred. Please try again.')
    
    return render_template('login.html')

@app.route('/logout')
@login_required
def logout():
    username = session.get('username', 'User')
    session.clear()
    flash(f'Goodbye {username}! You have been logged out successfully.', 'success')
    return redirect(url_for('login'))

@app.route('/profile/<username>')
@login_required
def profile(username):
    if session.get('username') != username:
        flash('You can only view your own profile', 'error')
        return redirect(url_for('profile', username=session.get('username')))
    
    try:
        # CRITICAL: Use DB_PATH, not 'users.db'
        conn = sqlite3.connect(DB_PATH)
        c = conn.cursor()
        c.execute("SELECT * FROM users WHERE username=?", (username,))
        user = c.fetchone()
        conn.close()
        
        if not user:
            flash('User not found', 'error')
            session.clear()
            return redirect(url_for('login'))
        
        return render_template('profile.html', user=user)
        
    except Exception as e:
        app.logger.error(f"Profile error: {str(e)}")
        flash('An error occurred', 'error')
        return redirect(url_for('login'))

@app.route('/upload/<username>', methods=['GET', 'POST'])
@login_required
def upload(username):
    if session.get('username') != username:
        flash('You can only upload files to your own profile', 'error')
        return redirect(url_for('profile', username=session.get('username')))
    
    if request.method == 'POST':
        if 'file' not in request.files:
            return render_template('upload.html', username=username, error='No file selected')
        
        file = request.files['file']
        
        if file.filename == '':
            return render_template('upload.html', username=username, error='No file selected')
        
        if not allowed_file(file.filename):
            return render_template('upload.html', username=username, 
                error=f'File type not allowed. Allowed: {", ".join(ALLOWED_EXTENSIONS)}')
        
        filename = secure_filename(file.filename)
        user_upload_dir = os.path.join(UPLOAD_FOLDER, username)
        os.makedirs(user_upload_dir, exist_ok=True)
        filepath = os.path.join(user_upload_dir, filename)
        
        try:
            file.save(filepath)
            
            word_count = 0
            if filename.endswith('.txt'):
                try:
                    with open(filepath, 'r', encoding='utf-8') as f:
                        text = f.read()
                        word_count = len(text.split())
                except:
                    word_count = 0
            
            # CRITICAL: Use DB_PATH
            conn = sqlite3.connect(DB_PATH)
            c = conn.cursor()
            c.execute("SELECT * FROM users WHERE username=?", (username,))
            user = c.fetchone()
            conn.close()
            
            flash(f'File "{filename}" uploaded successfully!', 'success')
            return render_template('profile.html', user=user, word_count=word_count, filename=filename)
            
        except Exception as e:
            app.logger.error(f"Upload error: {str(e)}")
            return render_template('upload.html', username=username, error='Upload failed')
    
    return render_template('upload.html', username=username)

@app.route('/download/<filename>')
@login_required
def download(filename):
    filename = secure_filename(filename)
    username = session.get('username')
    filepath = os.path.join(UPLOAD_FOLDER, username, filename)
    
    if not os.path.exists(filepath):
        flash('File not found', 'error')
        return redirect(url_for('profile', username=username))
    
    try:
        return send_file(filepath, as_attachment=True)
    except Exception as e:
        app.logger.error(f"Download error: {str(e)}")
        flash('Error downloading file', 'error')
        return redirect(url_for('profile', username=username))

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=80, debug=False)
