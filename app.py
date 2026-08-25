import http.server
import socketserver
import os
import json
import hashlib
from urllib.parse import parse_qs, urlparse
from email.parser import BytesParser
import mysql.connector

PORT = 8000
UPLOAD_DIR = 'uploads'

# MySQL Configuration
DB_CONFIG = {
    'host': 'localhost',
    'user': 'root',
    'password': '',          
    'database': 'tpo_database',
    'port': 3306
}

os.makedirs(UPLOAD_DIR, exist_ok=True)

def hash_password(password: str) -> str:
    """Hashes a plain-text password using SHA-256."""
    return hashlib.sha256(password.encode('utf-8')).hexdigest()

def get_db_connection():
    """Establishes connection with MySQL database."""
    return mysql.connector.connect(**DB_CONFIG)

def init_db():
    """Initializes tables and default admin user if not present."""
    conn = get_db_connection()
    cursor = conn.cursor()

    cursor.execute('''
        CREATE TABLE IF NOT EXISTS users (
            id INT AUTO_INCREMENT PRIMARY KEY,
            username VARCHAR(100) UNIQUE NOT NULL,
            password_hash VARCHAR(255) NOT NULL,
            role VARCHAR(50) NOT NULL
        ) ENGINE=InnoDB;
    ''')

    cursor.execute('''
        CREATE TABLE IF NOT EXISTS students (
            prn VARCHAR(100) PRIMARY KEY,
            name VARCHAR(255) NOT NULL,
            branch VARCHAR(100) NOT NULL,
            email VARCHAR(255) NOT NULL,
            tenth DOUBLE NOT NULL,
            twelfth DOUBLE NOT NULL,
            cgpa DOUBLE NOT NULL,
            backlogs INT NOT NULL,
            resume_name VARCHAR(255)
        ) ENGINE=InnoDB;
    ''')

    cursor.execute("SELECT id FROM users WHERE username = %s", ('admin',))
    if not cursor.fetchone():
        cursor.execute(
            "INSERT INTO users (username, password_hash, role) VALUES (%s, %s, %s)",
            ('admin', hash_password('admin123'), 'admin')
        )

    conn.commit()
    cursor.close()
    conn.close()

init_db()

class TPORequestHandler(http.server.SimpleHTTPRequestHandler):
    def do_GET(self):
        parsed_path = urlparse(self.path)
        
        if parsed_path.path in ('/', ''):
            self.send_response(302)
            self.send_header('Location', '/login.html')
            self.end_headers()
            return

        # API: Retrieve individual student data
        if parsed_path.path == '/api/student':
            params = parse_qs(parsed_path.query)
            prn = params.get('prn', [''])[0]

            conn = get_db_connection()
            cursor = conn.cursor(dictionary=True)
            cursor.execute("SELECT * FROM students WHERE prn = %s", (prn,))
            row = cursor.fetchone()
            cursor.close()
            conn.close()

            if row:
                self.respond_json(200, row)
            else:
                self.respond_json(404, {"error": "Student profile not found"})
            return

        # API: Filter students for TPO Dashboard
        if parsed_path.path == '/api/students':
            params = parse_qs(parsed_path.query)
            branch = params.get('branch', [''])[0]
            min_tenth = float(params.get('tenth', [0])[0] or 0)
            min_twelfth = float(params.get('twelfth', [0])[0] or 0)
            min_cgpa = float(params.get('cgpa', [0])[0] or 0)
            max_backlogs = int(params.get('backlogs', [100])[0] or 100)

            conn = get_db_connection()
            cursor = conn.cursor(dictionary=True)

            query = "SELECT * FROM students WHERE tenth >= %s AND twelfth >= %s AND cgpa >= %s AND backlogs <= %s"
            args = [min_tenth, min_twelfth, min_cgpa, max_backlogs]

            if branch:
                query += " AND branch = %s"
                args.append(branch)

            cursor.execute(query, tuple(args))
            rows = cursor.fetchall()
            cursor.close()
            conn.close()

            self.respond_json(200, rows)
            return

        return super().do_GET()

    def do_POST(self):
        parsed_path = urlparse(self.path)

        # 1. API: Register New User Account
        if parsed_path.path == '/api/register_user':
            length = int(self.headers.get('Content-Length', 0))
            data = json.loads(self.rfile.read(length).decode('utf-8'))
            username = data.get('username', '').strip()
            password = data.get('password', '').strip()
            role = data.get('role', 'student').strip()

            if not username or not password:
                self.respond_json(400, {"success": False, "error": "Username and password required."})
                return

            try:
                conn = get_db_connection()
                cursor = conn.cursor()
                cursor.execute(
                    "INSERT INTO users (username, password_hash, role) VALUES (%s, %s, %s)",
                    (username, hash_password(password), role)
                )
                conn.commit()
                cursor.close()
                conn.close()
                self.respond_json(200, {"success": True, "message": "Account created successfully."})
            except mysql.connector.IntegrityError:
                self.respond_json(409, {"success": False, "error": "Username or PRN already registered."})
            return

        # 2. API: Sign In Authentication
        if parsed_path.path == '/api/login':
            length = int(self.headers.get('Content-Length', 0))
            data = json.loads(self.rfile.read(length).decode('utf-8'))
            username = data.get('username', '').strip()
            password = data.get('password', '').strip()

            conn = get_db_connection()
            cursor = conn.cursor(dictionary=True)
            cursor.execute("SELECT role, password_hash FROM users WHERE username = %s", (username,))
            user = cursor.fetchone()
            cursor.close()
            conn.close()

            if user and user['password_hash'] == hash_password(password):
                self.respond_json(200, {"success": True, "role": user['role']})
            else:
                self.respond_json(401, {"success": False, "error": "Invalid username or password."})
            return

        # 3. API: Student Profile & Resume Upsert
        if parsed_path.path == '/api/register':
            content_type = self.headers.get('Content-Type', '')
            if 'multipart/form-data' in content_type:
                length = int(self.headers.get('Content-Length', 0))
                body = self.rfile.read(length)

                msg = BytesParser().parsebytes(b"Content-Type: " + content_type.encode() + b"\r\n\r\n" + body)
                form_fields = {}
                resume_filename = None

                for part in msg.get_payload():
                    name = part.get_param('name', header='content-disposition')
                    filename = part.get_filename()

                    if filename:
                        raw_data = part.get_payload(decode=True)
                        prn_prefix = form_fields.get('prn', 'temp')
                        clean_name = os.path.basename(filename)
                        saved_filename = f"{prn_prefix}_{clean_name}"
                        file_path = os.path.join(UPLOAD_DIR, saved_filename)
                        with open(file_path, 'wb') as f:
                            f.write(raw_data)
                        resume_filename = saved_filename
                    elif name:
                        form_fields[name] = part.get_payload(decode=True).decode('utf-8')

                prn = form_fields.get('prn')
                conn = get_db_connection()
                cursor = conn.cursor()

                # Retain old resume file if updating marks without uploading a new PDF
                if not resume_filename:
                    cursor.execute("SELECT resume_name FROM students WHERE prn = %s", (prn,))
                    existing = cursor.fetchone()
                    if existing:
                        resume_filename = existing[0]

                query = '''
                    INSERT INTO students (prn, name, branch, email, tenth, twelfth, cgpa, backlogs, resume_name)
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
                    ON DUPLICATE KEY UPDATE
                        name=VALUES(name),
                        branch=VALUES(branch),
                        email=VALUES(email),
                        tenth=VALUES(tenth),
                        twelfth=VALUES(twelfth),
                        cgpa=VALUES(cgpa),
                        backlogs=VALUES(backlogs),
                        resume_name=VALUES(resume_name);
                '''
                cursor.execute(query, (
                    prn,
                    form_fields.get('name'),
                    form_fields.get('branch'),
                    form_fields.get('email'),
                    float(form_fields.get('tenth', 0)),
                    float(form_fields.get('twelfth', 0)),
                    float(form_fields.get('cgpa', 0)),
                    int(form_fields.get('backlogs', 0)),
                    resume_filename
                ))
                conn.commit()
                cursor.close()
                conn.close()

                self.respond_json(200, {"success": True, "message": "Profile saved successfully."})
                return

        return super().do_POST()

    def respond_json(self, status_code, payload):
        self.send_response(status_code)
        self.send_header('Content-Type', 'application/json')
        self.end_headers()
        self.wfile.write(json.dumps(payload).encode('utf-8'))

with socketserver.TCPServer(("", PORT), TPORequestHandler) as httpd:
    print(f"Database Connected & Server Live at: http://127.0.0.1:{PORT}/")
    httpd.serve_forever()