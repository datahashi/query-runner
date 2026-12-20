CREATE TABLE public.orders (
    id            bigint PRIMARY KEY,
    customer_id   bigint,
    amount        numeric,
    region        text,
    status        text,
    created_at    timestamptz NOT NULL DEFAULT now(),
    internal_cost numeric,
    margin        numeric
);

CREATE TABLE public.employees (
    id   bigint PRIMARY KEY,
    name text
);

CREATE TABLE public.customers (
    id            bigint PRIMARY KEY,
    name          text,
    region        text,
    ssn           text,
    date_of_birth date
);

INSERT INTO public.orders (id, customer_id, amount, region, status, internal_cost, margin)
VALUES
    (1, 10, 100.00, 'US',   'open',    50, 10),
    (2, 11, 200.00, 'EU',   'open',    80, 20),
    (3, 12, 300.00, 'APAC', 'open',    90, 30),
    (4, 13,  10.00, 'US',   'deleted',  4,  1);

INSERT INTO public.employees (id, name) VALUES (1, 'hidden');

INSERT INTO public.customers (id, name, region, ssn, date_of_birth) VALUES
    (10, 'Acme Co',   'US', '000-00-0001', '1990-01-01'),
    (11, 'Nordwind',  'EU', '000-00-0002', '1985-05-05');
