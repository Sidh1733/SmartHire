import os
import re
import json
import urllib.parse
import hashlib
import datetime
from http.server import HTTPServer, SimpleHTTPRequestHandler
import mysql.connector
import jwt

try:
    from pypdf import PdfReader
except ImportError:
    PdfReader = None
    print("Warning: pypdf not installed. Run 'pip install pypdf' to enable PDF resume parsing.")

# Configuration
PORT = 8000
JWT_SECRET = "smarthire_jwt_secret_key_rit_2026"
JWT_ALGORITHM = "HS256"
ALLOWED_EXTENSIONS = {'.pdf', '.doc', '.docx'}
UPLOAD_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "uploads")

DB_CONFIG = {
    'host': 'localhost',
    'user': 'root',
    'password': '', 
    'database': 'tpo_database'
}

os.makedirs(UPLOAD_DIR, exist_ok=True)

SKILL_CATALOG = [
    "Python", "Java", "C++", "C#", "C", "JavaScript", "TypeScript", "SQL", "MySQL",
    "PostgreSQL", "MongoDB", "SQLite", "HTML", "CSS", "React", "Angular", "Vue",
    "Node.js", "Express", "Django", "Flask", "FastAPI", "Spring Boot", "Kotlin",
    "Android", "Flutter", "Git", "Docker", "Kubernetes", "AWS", "Azure", "Linux",
    "Machine Learning", "Deep Learning", "Data Science", "TensorFlow", "PyTorch",
    "OpenCV", "Pandas", "NumPy", "Power BI", "Tableau", "Excel", "Cybersecurity",
    "MATLAB", "AutoCAD", "SolidWorks", "ANSYS", "PLC", "SCADA", "Arduino",
    "Embedded C", "IoT", "ROS", "ROS2", "VLSI", "Verilog"
]

SJT_KEY = {
    "q1": {"b": 4, "a": 0, "c": 0, "d": 0},
    "q2": {"c": 4, "b": 2, "a": 0, "d": 0},
    "q3": {"b": 4, "a": 2, "c": 0, "d": 0},
    "q4": {"d": 4, "a": 0, "b": 0, "c": 0},
    "q5": {"a": 4, "b": 0, "c": 0, "d": 0},
    "q6": {"c": 4, "a": 0, "b": 0, "d": 0},
    "q7": {"b": 4, "a": 0, "c": 0, "d": 0},
    "q8": {"a": 4, "b": 0, "c": 0, "d": 0},
    "q9": {"d": 4, "b": 2, "a": 0, "c": 0},
    "q10": {"b": 4, "d": 2, "a": 0, "c": 0}
}

def hash_password(password):
    return hashlib.sha256(password.encode('utf-8')).hexdigest()

def extract_skills_from_pdf(file_path):
    """Extract text from a PDF resume and match against SKILL_CATALOG."""
    if not PdfReader or not file_path.lower().endswith('.pdf'):
        return ""

    try:
        reader = PdfReader(file_path)
        full_text = "\n".join((page.extract_text() or "") for page in reader.pages)
        found = []

        for skill in SKILL_CATALOG:
            # Use non-word boundaries so symbols like C++ and Node.js match cleanly
            pattern = r'(?<![A-Za-z0-9_])' + re.escape(skill) + r'(?![A-Za-z0-9_])'
            if re.search(pattern, full_text, re.IGNORECASE):
                found.append(skill)

        return ", ".join(found)
    except Exception as e:
        print(f"Resume parsing error: {e}")
        return ""

def get_db_connection():
    try:
        return mysql.connector.connect(**DB_CONFIG)
    except mysql.connector.Error as err:
        print(f"Database Connection Error: {err}")
        return None

def init_db():
    conn = mysql.connector.connect(
        host=DB_CONFIG['host'],
        user=DB_CONFIG['user'],
        password=DB_CONFIG['password']
    )
    cursor = conn.cursor()
    cursor.execute(f"CREATE DATABASE IF NOT EXISTS {DB_CONFIG['database']};")
    cursor.execute(f"USE {DB_CONFIG['database']};")

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INT AUTO_INCREMENT PRIMARY KEY,
            username VARCHAR(100) NOT NULL UNIQUE,
            password_hash VARCHAR(255) NOT NULL,
            role VARCHAR(50) NOT NULL DEFAULT 'student'
        );
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS students (
            prn VARCHAR(100) PRIMARY KEY,
            name VARCHAR(255) NOT NULL,
            branch VARCHAR(100) NOT NULL,
            email VARCHAR(255) NOT NULL,
            tenth DOUBLE NOT NULL,
            twelfth DOUBLE NOT NULL,
            cgpa DOUBLE NOT NULL,
            backlogs INT NOT NULL,
            resume_name VARCHAR(255) DEFAULT NULL,
            skills TEXT DEFAULT NULL,
            soft_skill_score INT DEFAULT 0,
            soft_skill_grade VARCHAR(50) DEFAULT 'Not Attempted'
        );
    """)

    try:
        cursor.execute("ALTER TABLE students ADD COLUMN skills TEXT DEFAULT NULL;")
    except mysql.connector.Error as err:
        if err.errno != 1060:  
            raise

    # Seed Default Administrator
    admin_pass = hash_password("admin123")
    cursor.execute("""
        INSERT IGNORE INTO users (username, password_hash, role)
        VALUES ('admin', %s, 'admin');
    """, (admin_pass,))

    conn.commit()
    cursor.close()
    conn.close()
    print("Database initialized successfully with default admin.")

class TPORequestHandler(SimpleHTTPRequestHandler):

    def respond_json(self, status, payload):
        self.send_response(status)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Access-Control-Allow-Origin', '*')
        self.end_headers()
        self.wfile.write(json.dumps(payload).encode('utf-8'))

    def verify_jwt(self, required_role=None):
        auth_header = self.headers.get('Authorization', '')
        if not auth_header.startswith('Bearer '):
            self.respond_json(401, {"success": False, "error": "Missing or invalid authorization token."})
            return None

        token = auth_header.split(' ', 1)[1].strip()
        try:
            payload = jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGORITHM])
        except jwt.ExpiredSignatureError:
            self.respond_json(401, {"success": False, "error": "Session expired. Please login again."})
            return None
        except jwt.InvalidTokenError:
            self.respond_json(401, {"success": False, "error": "Invalid token."})
            return None

        if required_role and payload.get('role') != required_role:
            self.respond_json(403, {"success": False, "error": "Access forbidden for your role."})
            return None

        return payload

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)

        # Block access to backend source files and hidden files
        if parsed.path.endswith('.py') or '/.' in parsed.path:
            self.respond_json(403, {"error": "Access denied"})
            return

        # Redirect root to login page
        if parsed.path == '/':
            self.send_response(302)
            self.send_header('Location', '/login.html')
            self.end_headers()
            return

        # Fetch single student record for profile auto-population
        if parsed.path == '/api/student':
            user = self.verify_jwt()
            if not user:
                return

            params = urllib.parse.parse_qs(parsed.query)
            prn = params.get('prn', [''])[0].strip()

            if user['role'] == 'student' and user['username'] != prn:
                self.respond_json(403, {"success": False, "error": "Cannot access another student's record."})
                return

            conn = get_db_connection()
            if not conn:
                self.respond_json(500, {"success": False, "error": "Database offline"})
                return

            cursor = conn.cursor(dictionary=True)
            cursor.execute("SELECT * FROM students WHERE prn = %s", (prn,))
            row = cursor.fetchone()
            cursor.close()
            conn.close()

            if row:
                self.respond_json(200, {"success": True, "student": row})
            else:
                self.respond_json(404, {"success": False, "error": "Student not found"})
            return

        # TPO Academic Desk Listing + Live ATS Skill Matching (Admin only)
        if parsed.path == '/api/students':
            if not self.verify_jwt(required_role='admin'):
                return

            params = urllib.parse.parse_qs(parsed.query)
            branch = params.get('branch', [''])[0].strip()
            cgpa = params.get('cgpa', [''])[0].strip()
            backlogs = params.get('backlogs', [''])[0].strip()
            tenth = params.get('tenth', [''])[0].strip()
            twelfth = params.get('twelfth', [''])[0].strip()
            req_skills_raw = params.get('skills', [''])[0].strip()

            query = "SELECT * FROM students WHERE 1=1"
            args = []

            if branch:
                if branch == "CSIT":
                    query += " AND (branch = 'CSIT' OR branch LIKE '%CSIT%' OR branch LIKE '%Information Technology%')"
                else:
                    query += " AND (branch = %s OR branch LIKE %s)"
                    args.extend([branch, f"%{branch}%"])

            try:
                if cgpa != '':
                    query += " AND cgpa >= %s"
                    args.append(float(cgpa))
                if backlogs != '':
                    query += " AND backlogs <= %s"
                    args.append(int(backlogs))
                if tenth != '':
                    query += " AND tenth >= %s"
                    args.append(float(tenth))
                if twelfth != '':
                    query += " AND twelfth >= %s"
                    args.append(float(twelfth))
            except ValueError:
                self.respond_json(400, {"error": "Invalid numeric filter value."})
                return

            conn = get_db_connection()
            if not conn:
                self.respond_json(500, {"error": "Database offline"})
                return

            cursor = conn.cursor(dictionary=True)
            query += " ORDER BY prn ASC"
            cursor.execute(query, tuple(args))
            rows = cursor.fetchall()
            cursor.close()
            conn.close()

            # Compute ATS Match Score if required skills were provided
            req_skills = [s.strip().lower() for s in req_skills_raw.split(',') if s.strip()]
            for row in rows:
                if req_skills:
                    student_skills = {
                        s.strip().lower()
                        for s in (row.get('skills') or '').split(',')
                        if s.strip()
                    }
                    matched_count = sum(1 for req in req_skills if req in student_skills)
                    row['ats_score'] = round((matched_count / len(req_skills)) * 100)
                else:
                    row['ats_score'] = None

            # Sort highest ATS match first when skills filter is active
            if req_skills:
                rows.sort(key=lambda r: (r['ats_score'], r['cgpa']), reverse=True)

            self.respond_json(200, rows)
            return

        # TPO Behavioral Desk Listing (Admin only)
        if parsed.path == '/api/soft_skills_candidates':
            if not self.verify_jwt(required_role='admin'):
                return

            params = urllib.parse.parse_qs(parsed.query)
            branch = params.get('branch', [''])[0].strip()
            min_score = params.get('min_score', [''])[0].strip()
            status = params.get('status', ['any'])[0].strip()

            query = "SELECT * FROM students WHERE 1=1"
            args = []

            if branch:
                if branch == "CSIT":
                    query += " AND (branch = 'CSIT' OR branch LIKE '%CSIT%' OR branch LIKE '%Information Technology%')"
                else:
                    query += " AND (branch = %s OR branch LIKE %s)"
                    args.extend([branch, f"%{branch}%"])

            try:
                if min_score != '':
                    query += " AND soft_skill_score >= %s"
                    args.append(int(min_score))
            except ValueError:
                self.respond_json(400, {"error": "Invalid minimum score value."})
                return

            if status == 'completed':
                query += " AND soft_skill_grade != 'Not Attempted'"
            elif status == 'pending':
                query += " AND soft_skill_grade = 'Not Attempted'"

            conn = get_db_connection()
            if not conn:
                self.respond_json(500, {"error": "Database offline"})
                return

            cursor = conn.cursor(dictionary=True)
            query += " ORDER BY soft_skill_score DESC, prn ASC"
            cursor.execute(query, tuple(args))
            rows = cursor.fetchall()
            cursor.close()
            conn.close()

            self.respond_json(200, rows)
            return

        return super().do_GET()

    def do_POST(self):
        parsed = urllib.parse.urlparse(self.path)

        # Student Registration (Public)
        if parsed.path == '/api/register_user':
            length = int(self.headers.get('Content-Length', 0))
            data = json.loads(self.rfile.read(length).decode('utf-8'))
            username = data.get('username', '').strip()
            password = data.get('password', '').strip()
            role = data.get('role', 'student').strip()

            if not username or not password:
                self.respond_json(400, {"success": False, "error": "PRN and password required."})
                return

            if role != 'student':
                self.respond_json(403, {"success": False, "error": "Admin registration restricted."})
                return

            conn = get_db_connection()
            if not conn:
                self.respond_json(500, {"success": False, "error": "Database offline."})
                return

            try:
                cursor = conn.cursor()
                cursor.execute(
                    "INSERT INTO users (username, password_hash, role) VALUES (%s, %s, %s)",
                    (username, hash_password(password), 'student')
                )
                conn.commit()
                cursor.close()
                conn.close()
                self.respond_json(200, {"success": True})
            except mysql.connector.IntegrityError:
                self.respond_json(409, {"success": False, "error": "Student PRN already registered."})
            except Exception as e:
                self.respond_json(500, {"success": False, "error": str(e)})
            return

        # User Authentication & JWT Issuance (Public)
        if parsed.path == '/api/login':
            length = int(self.headers.get('Content-Length', 0))
            data = json.loads(self.rfile.read(length).decode('utf-8'))
            username = data.get('username', '').strip()
            password = data.get('password', '').strip()

            conn = get_db_connection()
            if not conn:
                self.respond_json(500, {"success": False, "error": "Database offline."})
                return

            cursor = conn.cursor(dictionary=True)
            cursor.execute(
                "SELECT * FROM users WHERE username = %s AND password_hash = %s",
                (username, hash_password(password))
            )
            user = cursor.fetchone()
            cursor.close()
            conn.close()

            if user:
                token_payload = {
                    "username": user['username'],
                    "role": user['role'],
                    "exp": datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(hours=24)
                }
                token = jwt.encode(token_payload, JWT_SECRET, algorithm=JWT_ALGORITHM)
                self.respond_json(200, {
                    "success": True,
                    "role": user['role'],
                    "username": user['username'],
                    "token": token
                })
            else:
                self.respond_json(401, {"success": False, "error": "Invalid PRN/Username or Password."})
            return

        # Multipart Academic Profile & Resume Parser Handler (Student only)
        if parsed.path == '/api/register':
            user = self.verify_jwt(required_role='student')
            if not user:
                return

            content_type = self.headers.get('Content-Type', '')
            if 'multipart/form-data' not in content_type:
                self.respond_json(400, {"success": False, "error": "Multipart form expected"})
                return

            boundary = content_type.split("boundary=")[1].encode('utf-8')
            content_length = int(self.headers.get('Content-Length', 0))
            body = self.rfile.read(content_length)

            parts = body.split(b'--' + boundary)
            fields = {}
            uploaded_filename = None
            extracted_skills = None

            for part in parts:
                if not part or part == b'--\r\n' or part == b'--':
                    continue

                if b'\r\n\r\n' in part:
                    header_bytes, content_bytes = part.split(b'\r\n\r\n', 1)
                    if content_bytes.endswith(b'\r\n'):
                        content_bytes = content_bytes[:-2]

                    header_str = header_bytes.decode('utf-8', errors='ignore')

                    if 'filename="' not in header_str:
                        for line in header_str.split('\r\n'):
                            if 'name="' in line:
                                name = line.split('name="')[1].split('"')[0]
                                fields[name] = content_bytes.decode('utf-8', errors='ignore').strip()
                    else:
                        raw_filename = header_str.split('filename="')[1].split('"')[0].strip()
                        if raw_filename and len(content_bytes) > 0:
                            ext = os.path.splitext(raw_filename)[1].lower()
                            if ext not in ALLOWED_EXTENSIONS:
                                self.respond_json(400, {"success": False, "error": "Only PDF, DOC, and DOCX resumes are allowed."})
                                return

                            safe_name = f"{user['username']}_{os.path.basename(raw_filename)}"
                            file_path = os.path.join(UPLOAD_DIR, safe_name)
                            with open(file_path, 'wb') as f:
                                f.write(content_bytes)
                            uploaded_filename = safe_name
                            extracted_skills = extract_skills_from_pdf(file_path)

            prn = user['username']
            name = fields.get('name')
            branch = fields.get('branch')
            email = fields.get('email')
            tenth = fields.get('tenth')
            twelfth = fields.get('twelfth')
            cgpa = fields.get('cgpa')
            backlogs = fields.get('backlogs')

            if not all([prn, name, branch, email, tenth, twelfth, cgpa, backlogs]):
                self.respond_json(400, {"success": False, "error": "All fields are required."})
                return

            conn = get_db_connection()
            if not conn:
                self.respond_json(500, {"success": False, "error": "Database error"})
                return

            try:
                cursor = conn.cursor()
                if uploaded_filename:
                    sql = """
                        INSERT INTO students (prn, name, branch, email, tenth, twelfth, cgpa, backlogs, resume_name, skills)
                        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                        ON DUPLICATE KEY UPDATE
                            name = VALUES(name),
                            branch = VALUES(branch),
                            email = VALUES(email),
                            tenth = VALUES(tenth),
                            twelfth = VALUES(twelfth),
                            cgpa = VALUES(cgpa),
                            backlogs = VALUES(backlogs),
                            resume_name = VALUES(resume_name),
                            skills = VALUES(skills);
                    """
                    cursor.execute(sql, (prn, name, branch, email, float(tenth), float(twelfth), float(cgpa), int(backlogs), uploaded_filename, extracted_skills))
                else:
                    sql = """
                        INSERT INTO students (prn, name, branch, email, tenth, twelfth, cgpa, backlogs)
                        VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
                        ON DUPLICATE KEY UPDATE
                            name = VALUES(name),
                            branch = VALUES(branch),
                            email = VALUES(email),
                            tenth = VALUES(tenth),
                            twelfth = VALUES(twelfth),
                            cgpa = VALUES(cgpa),
                            backlogs = VALUES(backlogs);
                    """
                    cursor.execute(sql, (prn, name, branch, email, float(tenth), float(twelfth), float(cgpa), int(backlogs)))

                conn.commit()
                cursor.close()
                conn.close()
                self.respond_json(200, {"success": True, "extracted_skills": extracted_skills})
            except Exception as e:
                self.respond_json(500, {"success": False, "error": str(e)})
            return

        # Situational Judgement Test (SJT) Scoring Engine (Student only)
        if parsed.path == '/api/submit_sjt':
            user = self.verify_jwt(required_role='student')
            if not user:
                return

            length = int(self.headers.get('Content-Length', 0))
            data = json.loads(self.rfile.read(length).decode('utf-8'))
            prn = user['username']
            answers = data.get('answers', {})

            total_score = 0
            max_score = len(SJT_KEY) * 4

            for q_id, q_weights in SJT_KEY.items():
                chosen_opt = answers.get(q_id)
                total_score += q_weights.get(chosen_opt, 0)

            percentage = round((total_score / max_score) * 100)

            if percentage >= 80:
                tier = "Client-Ready (Top Tier)"
            elif percentage >= 60:
                tier = "Employable (Standard)"
            else:
                tier = "Needs Mentorship"

            conn = get_db_connection()
            if not conn:
                self.respond_json(500, {"success": False, "error": "Database offline."})
                return

            try:
                cursor = conn.cursor()
                cursor.execute("""
                    UPDATE students
                    SET soft_skill_score = %s, soft_skill_grade = %s
                    WHERE prn = %s;
                """, (percentage, tier, prn))
                updated_rows = cursor.rowcount
                conn.commit()
                cursor.close()
                conn.close()

                if updated_rows == 0:
                    self.respond_json(400, {
                        "success": False,
                        "error": "Academic profile not found. Please complete Section 1 (Academic Profile) before taking the SJT."
                    })
                    return

                self.respond_json(200, {
                    "success": True,
                    "score": percentage,
                    "grade": tier
                })
            except Exception as e:
                self.respond_json(500, {"success": False, "error": str(e)})
            return

        self.respond_json(404, {"error": "Endpoint not found"})

if __name__ == '__main__':
    init_db()
    server = HTTPServer(('localhost', PORT), TPORequestHandler)
    print(f"SmartHire Server running at http://localhost:{PORT}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down SmartHire server gracefully.")
        server.server_close()