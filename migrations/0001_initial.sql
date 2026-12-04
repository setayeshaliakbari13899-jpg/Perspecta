PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS users (
  telegram_id TEXT PRIMARY KEY,
  first_name TEXT NOT NULL DEFAULT '',
  last_name TEXT NOT NULL DEFAULT '',
  username TEXT,
  role TEXT NOT NULL DEFAULT 'student' CHECK (role IN ('student','teacher','school_admin','admin')),
  image_count INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  updated_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS schools (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS school_memberships (
  school_id TEXT NOT NULL REFERENCES schools(id) ON DELETE CASCADE,
  telegram_id TEXT NOT NULL REFERENCES users(telegram_id) ON DELETE CASCADE,
  school_role TEXT NOT NULL CHECK (school_role IN ('student','teacher','school_admin')),
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  PRIMARY KEY (school_id, telegram_id)
);

CREATE TABLE IF NOT EXISTS homework_submissions (
  id TEXT PRIMARY KEY,
  student_telegram_id TEXT NOT NULL REFERENCES users(telegram_id),
  object_key TEXT NOT NULL UNIQUE,
  file_name TEXT NOT NULL,
  mime_type TEXT NOT NULL,
  file_size INTEGER NOT NULL,
  status TEXT NOT NULL DEFAULT 'submitted' CHECK (status IN ('submitted','reviewed')),
  teacher_feedback TEXT,
  grade REAL,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS assignments (
  id TEXT PRIMARY KEY,
  school_id TEXT REFERENCES schools(id),
  teacher_telegram_id TEXT NOT NULL REFERENCES users(telegram_id),
  title TEXT NOT NULL,
  description TEXT,
  due_at TEXT,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS exams (
  id TEXT PRIMARY KEY,
  school_id TEXT REFERENCES schools(id),
  teacher_telegram_id TEXT NOT NULL REFERENCES users(telegram_id),
  title TEXT NOT NULL,
  exam_type TEXT NOT NULL DEFAULT 'quiz' CHECK (exam_type IN ('quiz','practical')),
  starts_at TEXT,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS grades (
  id TEXT PRIMARY KEY,
  exam_id TEXT NOT NULL REFERENCES exams(id) ON DELETE CASCADE,
  student_telegram_id TEXT NOT NULL REFERENCES users(telegram_id),
  score REAL NOT NULL,
  feedback TEXT,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  UNIQUE (exam_id, student_telegram_id)
);

CREATE TABLE IF NOT EXISTS subscriptions (
  id TEXT PRIMARY KEY,
  telegram_id TEXT NOT NULL REFERENCES users(telegram_id),
  plan TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('pending','active','expired','cancelled')),
  starts_at TEXT,
  ends_at TEXT,
  payment_reference TEXT,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE INDEX IF NOT EXISTS idx_homework_student ON homework_submissions(student_telegram_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_memberships_user ON school_memberships(telegram_id);
CREATE INDEX IF NOT EXISTS idx_subscriptions_user ON subscriptions(telegram_id, status);
