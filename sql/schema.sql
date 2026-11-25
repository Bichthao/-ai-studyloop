CREATE TABLE IF NOT EXISTS users (
 id uuid PRIMARY KEY, name varchar(120) NOT NULL, email varchar(254) NOT NULL UNIQUE,
 password_hash text NOT NULL, role varchar(12) NOT NULL CHECK(role IN ('student','teacher')),
 created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS sessions (
 token_hash char(64) PRIMARY KEY, user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 expires_at timestamptz NOT NULL, created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS sessions_user_id_idx ON sessions(user_id);
CREATE TABLE IF NOT EXISTS reports (
 id uuid PRIMARY KEY, user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 created_at timestamptz NOT NULL DEFAULT now(), correct integer NOT NULL, total integer NOT NULL,
 percent integer NOT NULL, stats jsonb NOT NULL, wrong jsonb NOT NULL, plan jsonb NOT NULL,
 analysis_mode text NOT NULL, status varchar(20) NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','approved','revision_requested')),
 teacher_note text NOT NULL DEFAULT '', approved_at timestamptz
);
CREATE INDEX IF NOT EXISTS reports_user_time_idx ON reports(user_id,created_at DESC);
CREATE TABLE IF NOT EXISTS attempts (
 id uuid PRIMARY KEY REFERENCES reports(id) ON DELETE CASCADE,
 user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 answers jsonb NOT NULL, created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS audit_events (
 id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY, actor_id uuid REFERENCES users(id) ON DELETE SET NULL,
 action text NOT NULL, resource_id uuid, created_at timestamptz NOT NULL DEFAULT now()
);
