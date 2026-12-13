CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT UNIQUE, password TEXT, reset_token TEXT, birthdate TEXT, newsletter INTEGER);
CREATE TABLE notes (id INTEGER PRIMARY KEY, owner INTEGER, title TEXT, body_html TEXT);
