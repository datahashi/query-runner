-- Seed for the `mysql` engines-profile service.
CREATE TABLE app.orders (
    id     bigint PRIMARY KEY,
    amount decimal(10,2),
    region varchar(8)
);
CREATE TABLE app.customers (
    id   bigint PRIMARY KEY,
    name varchar(64)
);
INSERT INTO app.orders (id, amount, region) VALUES (1, 9.50, 'US'), (2, 20.00, 'EU');
INSERT INTO app.customers (id, name) VALUES (1, 'Ada');
