create table if not exists counts (id integer primary key check (id = 1), downloads integer not null, github integer not null, crates integer not null, at text not null);
