-- Facts about the server installation itself. install_id ties the
-- database to the server's data directory (device CA), so a server that
-- comes up with one of them missing refuses to start instead of silently
-- running on an empty store.
CREATE TABLE server_meta (
    key    text PRIMARY KEY,
    value  text NOT NULL
);
