const http = require('http');
const fs = require('fs');
const path = require('path');
const url = require('url');
const querystring = require('querystring');
const sqlite3 = require('sqlite3').verbose();
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');

const PORT = 3000;
const JWT_SECRET = 'your-secret-key-change-in-production';

// Initialize Database
const db = new sqlite3.Database('./database.sqlite');

// Create tables
db.serialize(() => {
  // Users table
  db.run(`CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    email TEXT UNIQUE NOT NULL,
    password TEXT NOT NULL,
    role TEXT NOT NULL CHECK(role IN ('employee', 'manager', 'hr')),
    department TEXT,
    manager_id INTEGER,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (manager_id) REFERENCES users (id)
  )`);

  // Leave requests table
  db.run(`CREATE TABLE IF NOT EXISTS leave_requests (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    employee_id INTEGER NOT NULL,
    leave_type TEXT NOT NULL,
    start_date DATE NOT NULL,
    end_date DATE NOT NULL,
    days_requested INTEGER NOT NULL,
    reason TEXT,
    status TEXT DEFAULT 'pending' CHECK(status IN ('pending', 'approved', 'rejected')),
    manager_id INTEGER,
    manager_comments TEXT,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (employee_id) REFERENCES users (id),
    FOREIGN KEY (manager_id) REFERENCES users (id)
  )`);

  // Insert default users
  const defaultUsers = [
    { username: 'admin', email: 'admin@company.com', password: 'admin123', role: 'hr', department: 'HR' },
    { username: 'manager1', email: 'manager1@company.com', password: 'manager123', role: 'manager', department: 'IT' },
    { username: 'employee1', email: 'employee1@company.com', password: 'emp123', role: 'employee', department: 'IT', manager_id: 2 }
  ];

  defaultUsers.forEach(user => {
    const hashedPassword = bcrypt.hashSync(user.password, 10);
    db.run(`INSERT OR IGNORE INTO users (username, email, password, role, department, manager_id) VALUES (?, ?, ?, ?, ?, ?)`,
      [user.username, user.email, hashedPassword, user.role, user.department, user.manager_id || null]);
  });
});

// Utility functions
const getContentType = (filePath) => {
  const ext = path.extname(filePath);
  const mimeTypes = {
    '.html': 'text/html',
    '.css': 'text/css',
    '.js': 'text/javascript',
    '.json': 'application/json'
  };
  return mimeTypes[ext] || 'text/plain';
};

const verifyToken = (token) => {
  try {
    return jwt.verify(token, JWT_SECRET);
  } catch {
    return null;
  }
};

const server = http.createServer((req, res) => {
  const parsedUrl = url.parse(req.url, true);
  const pathname = parsedUrl.pathname;
  
  // CORS headers
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PUT, DELETE');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization');

  if (req.method === 'OPTIONS') {
    res.writeHead(200);
    res.end();
    return;
  }

  // Serve static files
  if (pathname === '/' || pathname.endsWith('.html') || pathname.endsWith('.css') || pathname.endsWith('.js')) {
    let filePath = pathname === '/' ? '/public/index.html' : `/public${pathname}`;
    filePath = path.join(__dirname, filePath);

    fs.readFile(filePath, (err, data) => {
      if (err) {
        res.writeHead(404, { 'Content-Type': 'text/html' });
        res.end('<h1>404 - File Not Found</h1>');
        return;
      }
      res.writeHead(200, { 'Content-Type': getContentType(filePath) });
      res.end(data);
    });
    return;
  }

  // API Routes
  if (pathname.startsWith('/api/')) {
    let body = '';
    req.on('data', chunk => body += chunk);
    req.on('end', () => {
      const data = body ? JSON.parse(body) : {};
      handleAPIRequest(req, res, pathname, data);
    });
    return;
  }

  // 404 for other routes
  res.writeHead(404, { 'Content-Type': 'text/html' });
  res.end('<h1>404 - Page Not Found</h1>');
});

function handleAPIRequest(req, res, pathname, data) {
  res.setHeader('Content-Type', 'application/json');

  // Login
  if (pathname === '/api/login' && req.method === 'POST') {
    const { username, password } = data;
    
    db.get('SELECT * FROM users WHERE username = ?', [username], (err, user) => {
      if (err || !user || !bcrypt.compareSync(password, user.password)) {
        res.writeHead(401);
        res.end(JSON.stringify({ error: 'Invalid credentials' }));
        return;
      }

      const token = jwt.sign({ id: user.id, username: user.username, role: user.role }, JWT_SECRET, { expiresIn: '24h' });
      res.writeHead(200);
      res.end(JSON.stringify({ 
        token, 
        user: { id: user.id, username: user.username, role: user.role, department: user.department } 
      }));
    });
    return;
  }

  // Get user info
  if (pathname === '/api/user' && req.method === 'GET') {
    const token = req.headers.authorization?.split(' ')[1];
    const decoded = verifyToken(token);
    
    if (!decoded) {
      res.writeHead(401);
      res.end(JSON.stringify({ error: 'Unauthorized' }));
      return;
    }

    db.get('SELECT id, username, email, role, department FROM users WHERE id = ?', [decoded.id], (err, user) => {
      if (err || !user) {
        res.writeHead(404);
        res.end(JSON.stringify({ error: 'User not found' }));
        return;
      }
      res.writeHead(200);
      res.end(JSON.stringify(user));
    });
    return;
  }

  // Submit leave request
  if (pathname === '/api/leave-requests' && req.method === 'POST') {
    const token = req.headers.authorization?.split(' ')[1];
    const decoded = verifyToken(token);
    
    if (!decoded) {
      res.writeHead(401);
      res.end(JSON.stringify({ error: 'Unauthorized' }));
      return;
    }

    const { leave_type, start_date, end_date, reason } = data;
    const days_requested = Math.ceil((new Date(end_date) - new Date(start_date)) / (1000 * 60 * 60 * 24)) + 1;

    // Get manager_id for the employee
    db.get('SELECT manager_id FROM users WHERE id = ?', [decoded.id], (err, user) => {
      if (err) {
        res.writeHead(500);
        res.end(JSON.stringify({ error: 'Database error' }));
        return;
      }

      db.run(`INSERT INTO leave_requests (employee_id, leave_type, start_date, end_date, days_requested, reason, manager_id) 
              VALUES (?, ?, ?, ?, ?, ?, ?)`,
        [decoded.id, leave_type, start_date, end_date, days_requested, reason, user.manager_id], 
        function(err) {
          if (err) {
            res.writeHead(500);
            res.end(JSON.stringify({ error: 'Failed to submit request' }));
            return;
          }
          res.writeHead(201);
          res.end(JSON.stringify({ message: 'Leave request submitted successfully', id: this.lastID }));
        });
    });
    return;
  }

  // Get leave requests
  if (pathname === '/api/leave-requests' && req.method === 'GET') {
    const token = req.headers.authorization?.split(' ')[1];
    const decoded = verifyToken(token);
    
    if (!decoded) {
      res.writeHead(401);
      res.end(JSON.stringify({ error: 'Unauthorized' }));
      return;
    }

    let query = '';
    let params = [];

    if (decoded.role === 'employee') {
      query = `SELECT lr.*, u.username as employee_name FROM leave_requests lr 
               JOIN users u ON lr.employee_id = u.id WHERE lr.employee_id = ? ORDER BY lr.created_at DESC`;
      params = [decoded.id];
    } else if (decoded.role === 'manager') {
      query = `SELECT lr.*, u.username as employee_name FROM leave_requests lr 
               JOIN users u ON lr.employee_id = u.id WHERE lr.manager_id = ? ORDER BY lr.created_at DESC`;
      params = [decoded.id];
    } else if (decoded.role === 'hr') {
      query = `SELECT lr.*, u.username as employee_name, m.username as manager_name 
               FROM leave_requests lr 
               JOIN users u ON lr.employee_id = u.id 
               LEFT JOIN users m ON lr.manager_id = m.id 
               ORDER BY lr.created_at DESC`;
      params = [];
    }

    db.all(query, params, (err, rows) => {
      if (err) {
        res.writeHead(500);
        res.end(JSON.stringify({ error: 'Database error' }));
        return;
      }
      res.writeHead(200);
      res.end(JSON.stringify(rows));
    });
    return;
  }

  // Update leave request status (Manager/HR)
  if (pathname.startsWith('/api/leave-requests/') && req.method === 'PUT') {
    const token = req.headers.authorization?.split(' ')[1];
    const decoded = verifyToken(token);
    
    if (!decoded || (decoded.role !== 'manager' && decoded.role !== 'hr')) {
      res.writeHead(401);
      res.end(JSON.stringify({ error: 'Unauthorized' }));
      return;
    }

    const requestId = pathname.split('/')[3];
    const { status, manager_comments } = data;

    db.run(`UPDATE leave_requests SET status = ?, manager_comments = ?, updated_at = CURRENT_TIMESTAMP 
            WHERE id = ?`, [status, manager_comments, requestId], function(err) {
      if (err) {
        res.writeHead(500);
        res.end(JSON.stringify({ error: 'Failed to update request' }));
        return;
      }
      res.writeHead(200);
      res.end(JSON.stringify({ message: 'Request updated successfully' }));
    });
    return;
  }

  // Get dashboard stats (HR only)
  if (pathname === '/api/dashboard-stats' && req.method === 'GET') {
    const token = req.headers.authorization?.split(' ')[1];
    const decoded = verifyToken(token);
    
    if (!decoded || decoded.role !== 'hr') {
      res.writeHead(401);
      res.end(JSON.stringify({ error: 'Unauthorized' }));
      return;
    }

    const stats = {};
    
    // Get total requests
    db.get('SELECT COUNT(*) as total FROM leave_requests', (err, result) => {
      if (err) {
        res.writeHead(500);
        res.end(JSON.stringify({ error: 'Database error' }));
        return;
      }
      stats.total = result.total;

      // Get pending requests
      db.get('SELECT COUNT(*) as pending FROM leave_requests WHERE status = "pending"', (err, result) => {
        if (err) {
          res.writeHead(500);
          res.end(JSON.stringify({ error: 'Database error' }));
          return;
        }
        stats.pending = result.pending;

        // Get approved requests
        db.get('SELECT COUNT(*) as approved FROM leave_requests WHERE status = "approved"', (err, result) => {
          if (err) {
            res.writeHead(500);
            res.end(JSON.stringify({ error: 'Database error' }));
            return;
          }
          stats.approved = result.approved;

          // Get rejected requests
          db.get('SELECT COUNT(*) as rejected FROM leave_requests WHERE status = "rejected"', (err, result) => {
            if (err) {
              res.writeHead(500);
              res.end(JSON.stringify({ error: 'Database error' }));
              return;
            }
            stats.rejected = result.rejected;

            res.writeHead(200);
            res.end(JSON.stringify(stats));
          });
        });
      });
    });
    return;
  }

  // New API endpoint: Get total number of non-HR employees
  if (pathname === '/api/users/count' && req.method === 'GET') {
    const token = req.headers.authorization?.split(' ')[1];
    const decoded = verifyToken(token);
    
    if (!decoded || decoded.role !== 'hr') { // Only HR can access this for now
      res.writeHead(401);
      res.end(JSON.stringify({ error: 'Unauthorized' }));
      return;
    }

    db.get('SELECT COUNT(*) as count FROM users WHERE role != "hr"', (err, result) => {
      if (err) {
        res.writeHead(500);
        res.end(JSON.stringify({ error: 'Database error' }));
        return;
      }
      res.writeHead(200);
      res.end(JSON.stringify({ count: result.count }));
    });
    return;
  }

  // Default 404 for API
  res.writeHead(404);
  res.end(JSON.stringify({ error: 'API endpoint not found' }));
}

server.listen(PORT, () => {
  console.log(`Employee Leave Management System running on http://localhost:${PORT}`);
  console.log('\nDefault login credentials:');
  console.log('HR Admin: admin / admin123');
  console.log('Manager: manager1 / manager123');
  console.log('Employee: employee1 / emp123');
});