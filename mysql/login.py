from flask import Flask, request, jsonify, send_from_directory
from flask_cors import CORS
import pymysql
import os
import uuid
import secrets
import hashlib
from werkzeug.utils import secure_filename
import openpyxl
from openpyxl.utils import get_column_letter

app = Flask(__name__)
CORS(app)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
UPLOAD_DIR = os.path.join(BASE_DIR, 'uploads')
EXPORT_DIR = os.path.join(BASE_DIR, 'exports')
os.makedirs(UPLOAD_DIR, exist_ok=True)
os.makedirs(EXPORT_DIR, exist_ok=True)

ALLOWED_IMG = {'.jpg', '.jpeg', '.png', '.gif', '.bmp', '.webp'}
ALLOWED_VID = {'.mp4', '.webm', '.ogg', '.mov'}
MAX_FILE_SIZE = 50 * 1024 * 1024

DB_CONFIG = {
    'host': 'localhost',
    'port': 3306,
    'user': 'root',
    'password': 'root',
    'database': 'saved_items_db',
    'charset': 'utf8mb4'
}

def get_db_connection():
    return pymysql.connect(**DB_CONFIG)

# ========== Token Store (DB-based, survives restart) ==========
def save_token(token, username):
    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        cursor.execute("INSERT INTO tokens (token, username) VALUES (%s, %s)", (token, username))
        conn.commit()
    finally:
        conn.close()

def get_username_by_token(token):
    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        cursor.execute("SELECT username FROM tokens WHERE token = %s", (token,))
        row = cursor.fetchone()
        return row[0] if row else None
    finally:
        conn.close()

def revoke_token(token):
    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        cursor.execute("DELETE FROM tokens WHERE token = %s", (token,))
        conn.commit()
    finally:
        conn.close()

def md5_encrypt(password):
    md5 = hashlib.md5()
    md5.update(password.encode('utf-8'))
    return md5.hexdigest()

def generate_token(username):
    return secrets.token_hex(32)

def allowed_file(filename, allowed_exts):
    _, ext = os.path.splitext(filename)
    return ext.lower() in allowed_exts

def verify_token_and_get_user():
    """验证 token 并返回用户名，如果不合法返回 None"""
    auth = request.headers.get('Authorization', '')
    if not auth.startswith('Bearer '):
        return None
    token = auth[7:]
    username = get_username_by_token(token)
    return username

# ========== Init DB ==========
def init_db():
    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS users (
                id INT PRIMARY KEY AUTO_INCREMENT,
                username VARCHAR(80) UNIQUE NOT NULL,
                password_hash VARCHAR(255) NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        ''')
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS tokens (
                id INT PRIMARY KEY AUTO_INCREMENT,
                token VARCHAR(255) UNIQUE NOT NULL,
                username VARCHAR(80) NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        ''')
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS items (
                id INT PRIMARY KEY AUTO_INCREMENT,
                username VARCHAR(80) NOT NULL,
                content_type VARCHAR(10) NOT NULL,
                content TEXT,
                filename VARCHAR(255),
                file_path VARCHAR(500),
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        ''')
        conn.commit()
        print("ok: Database tables initialized")
    except Exception as e:
        print(f"error: {e}")
    finally:
        conn.close()

# ========== Pages ==========
@app.route('/')
def login_page():
    return send_from_directory(BASE_DIR, 'login.html')

@app.route('/main.html')
@app.route('/api/main.html')
def main_page():
    return send_from_directory(BASE_DIR, 'main.html')

# ========== Auth API ==========
@app.route('/api/register', methods=['POST'])
def register():
    try:
        data = request.get_json()
        username = data.get('username', '').strip()
        password = data.get('password', '')

        if not username or not password:
            return jsonify({'success': False, 'error': 'Username and password required'}), 400
        if len(username) < 3:
            return jsonify({'success': False, 'error': 'Username must be at least 3 characters'}), 400
        if len(password) < 6:
            return jsonify({'success': False, 'error': 'Password must be at least 6 characters'}), 400

        conn = get_db_connection()
        try:
            cursor = conn.cursor()
            cursor.execute('SELECT id FROM users WHERE username = %s', (username,))
            if cursor.fetchone():
                return jsonify({'success': False, 'error': 'Username already exists'}), 400

            password_hash = md5_encrypt(password)
            cursor.execute('INSERT INTO users (username, password_hash) VALUES (%s, %s)', (username, password_hash))
            conn.commit()
            return jsonify({'success': True, 'message': 'User registered successfully'})
        finally:
            conn.close()
    except Exception as e:
        print(f"Register error: {e}")
        return jsonify({'success': False, 'error': 'Internal server error'}), 500

@app.route('/api/login', methods=['POST'])
def login():
    try:
        data = request.get_json()
        username = data.get('username', '').strip()
        password = data.get('password', '')

        print("test name:", username, ",pwd:", password)

        if not username or not password:
            return jsonify({'success': False, 'error': 'Username and password required'}), 400

        conn = get_db_connection()
        try:
            cursor = conn.cursor()
            cursor.execute('SELECT username, password_hash FROM users WHERE username = %s', (username,))
            user = cursor.fetchone()

            if not user:
                return jsonify({'success': False, 'error': 'Invalid username or password'}), 401

            stored_username, stored_hash = user

            if md5_encrypt(password) == stored_hash:
                token = generate_token(username)
                save_token(token, username)
                return jsonify({
                    'success': True,
                    'message': 'Login successful',
                    'token': token,
                    'username': username
                })
            else:
                return jsonify({'success': False, 'error': 'Invalid username or password'}), 401
        finally:
            conn.close()
    except Exception as e:
        print(f"Login error: {e}")
        return jsonify({'success': False, 'error': 'Internal server error'}), 500

@app.route('/api/logout', methods=['POST'])
def logout():
    auth = request.headers.get('Authorization', '')
    if auth.startswith('Bearer '):
        revoke_token(auth[7:])
    return jsonify({'success': True})

@app.route('/api/user')
def get_user():
    username = verify_token_and_get_user()
    if not username:
        return jsonify({'success': False, 'error': 'No token or invalid token'}), 401
    return jsonify({'success': True, 'username': username})

# ========== Items API ==========
@app.route('/api/items', methods=['GET'])
def list_items():
    username = verify_token_and_get_user()
    if not username:
        return jsonify({'success': False, 'error': 'No token or invalid token'}), 401
    try:
        conn = get_db_connection()
        try:
            cursor = conn.cursor()
            cursor.execute(
                "SELECT id, content_type, content, filename, file_path, created_at FROM items WHERE username = %s ORDER BY created_at DESC",
                (username,)
            )
            items = []
            for row in cursor.fetchall():
                items.append({
                    'id': row[0],
                    'content_type': row[1],
                    'content': row[2],
                    'filename': row[3],
                    'file_path': row[4],
                    'created_at': str(row[5]) if row[5] else ''
                })
            return jsonify({'success': True, 'data': items})
        finally:
            conn.close()
    except Exception as e:
        print(f"List error: {e}")
        return jsonify({'success': False, 'error': str(e)}), 500

@app.route('/api/items', methods=['POST'])
def create_item():
    username = verify_token_and_get_user()
    if not username:
        return jsonify({'success': False, 'error': 'No token or invalid token'}), 401
    try:
        content_type = request.form.get('content_type', 'text')
        text_content = request.form.get('content', '')
        file = request.files.get('file')

        if content_type == 'text' and not text_content.strip():
            return jsonify({'success': False, 'error': 'Text content required'}), 400

        filename = None
        file_path = None

        if file and file.filename:
            original_name = secure_filename(file.filename)
            if content_type == 'image' and not allowed_file(original_name, ALLOWED_IMG):
                return jsonify({'success': False, 'error': 'Invalid image format'}), 400
            if content_type == 'video' and not allowed_file(original_name, ALLOWED_VID):
                return jsonify({'success': False, 'error': 'Invalid video format'}), 400

            file.seek(0, os.SEEK_END)
            if file.tell() > MAX_FILE_SIZE:
                return jsonify({'success': False, 'error': 'File too large (max 50MB)'}), 400
            file.seek(0)

            _, ext = os.path.splitext(original_name)
            unique_name = f"{uuid.uuid4().hex}{ext}"
            file.save(os.path.join(UPLOAD_DIR, unique_name))
            filename = original_name
            file_path = f"/uploads/{unique_name}"

        conn = get_db_connection()
        try:
            cursor = conn.cursor()
            cursor.execute(
                "INSERT INTO items (username, content_type, content, filename, file_path) VALUES (%s, %s, %s, %s, %s)",
                (username, content_type, text_content, filename, file_path)
            )
            conn.commit()
            item_id = cursor.lastrowid
            cursor.execute("SELECT id, content_type, content, filename, file_path, created_at FROM items WHERE id = %s", (item_id,))
            row = cursor.fetchone()
            item = {'id': row[0], 'content_type': row[1], 'content': row[2], 'filename': row[3], 'file_path': row[4], 'created_at': str(row[5]) if row[5] else ''}
            return jsonify({'success': True, 'data': item})
        finally:
            conn.close()
    except Exception as e:
        print(f"Create error: {e}")
        return jsonify({'success': False, 'error': str(e)}), 500

@app.route('/api/items/<int:item_id>', methods=['DELETE'])
def delete_item(item_id):
    username = verify_token_and_get_user()
    if not username:
        return jsonify({'success': False, 'error': 'No token or invalid token'}), 401
    try:
        conn = get_db_connection()
        try:
            cursor = conn.cursor()
            cursor.execute("SELECT file_path FROM items WHERE id = %s AND username = %s", (item_id, username))
            row = cursor.fetchone()
            if not row:
                return jsonify({'success': False, 'error': 'Not found'}), 404
            if row[0]:
                disk_path = os.path.join(UPLOAD_DIR, os.path.basename(row[0]))
                if os.path.exists(disk_path):
                    os.remove(disk_path)
            cursor.execute("DELETE FROM items WHERE id = %s AND username = %s", (item_id, username))
            conn.commit()
            return jsonify({'success': True})
        finally:
            conn.close()
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500

@app.route('/uploads/<path:filename>')
def uploaded_file(filename):
    return send_from_directory(UPLOAD_DIR, filename)

# ========== Export API ==========
@app.route('/api/export')
def export_items():
    username = verify_token_and_get_user()
    if not username:
        return jsonify({'success': False, 'error': 'No token or invalid token'}), 401
    try:
        conn = get_db_connection()
        try:
            cursor = conn.cursor()
            cursor.execute(
                "SELECT id, content_type, content, filename, file_path, created_at FROM items WHERE username = %s ORDER BY created_at DESC",
                (username,)
            )
            items = cursor.fetchall()
        finally:
            conn.close()

        wb = openpyxl.Workbook()
        ws = wb.active
        ws.title = "My Items"

        # Header row
        headers = ['ID', 'Type', 'Content', 'Filename', 'File Path', 'Created At']
        for col, h in enumerate(headers, 1):
            ws.cell(row=1, column=col, value=h)

        # Header style
        header_fill = openpyxl.styles.PatternFill(start_color="4472C4", end_color="4472C4", fill_type="solid")
        header_font = openpyxl.styles.Font(color="FFFFFF", bold=True, size=11)
        for col in range(1, len(headers) + 1):
            cell = ws.cell(row=1, column=col)
            cell.fill = header_fill
            cell.font = header_font
            cell.alignment = openpyxl.styles.Alignment(horizontal='center', vertical='center')

        # Data rows
        for row_idx, item in enumerate(items, 2):
            ws.cell(row=row_idx, column=1, value=item[0])
            ws.cell(row=row_idx, column=2, value=item[1])
            ws.cell(row=row_idx, column=3, value=item[2] if item[2] else '')
            ws.cell(row=row_idx, column=4, value=item[3] if item[3] else '')
            ws.cell(row=row_idx, column=5, value=item[4] if item[4] else '')
            ws.cell(row=row_idx, column=6, value=str(item[5]) if item[5] else '')

        # Auto-width
        for col in range(1, len(headers) + 1):
            ws.column_dimensions[get_column_letter(col)].width = 20

        filename = f"items_{username}_{uuid.uuid4().hex[:8]}.xlsx"
        filepath = os.path.join(EXPORT_DIR, filename)
        wb.save(filepath)

        return send_from_directory(EXPORT_DIR, filename, as_attachment=True, download_name=filename)
    except Exception as e:
        print(f"Export error: {e}")
        return jsonify({'success': False, 'error': str(e)}), 500

if __name__ == '__main__':
    init_db()
    print("Server starting on http://127.0.0.1:5001")
    app.run(debug=True, host='127.0.0.1', port=5001)
