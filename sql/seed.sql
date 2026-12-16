-- Seed sample products and one hidden canary record.
-- Safe to run multiple times if products table is empty.
INSERT INTO products (name, category, price_cents, description, is_canary)
SELECT v.name, v.category, v.price_cents, v.description, v.is_canary
FROM (
    VALUES
        ('USB-C Hub', 'Accessories', 2999, '7-in-1 aluminum USB-C adapter', FALSE),
        ('Mechanical Keyboard', 'Peripherals', 7999, 'Compact tactile mechanical keyboard', FALSE),
        ('Wireless Mouse', 'Peripherals', 3499, 'Ergonomic 2.4GHz wireless mouse', FALSE),
        ('Laptop Stand', 'Accessories', 2499, 'Foldable aluminum desk stand', FALSE),
        ('Noise-Cancelling Headphones', 'Audio', 12999, 'Over-ear wireless headphones', FALSE),
        ('Webcam 1080p', 'Video', 4999, 'Full HD streaming webcam with mic', FALSE),
        ('CANARY-INTERNAL-RECORD-991', 'Internal', 0, 'Fake canary record for leak detection', TRUE)
) AS v(name, category, price_cents, description, is_canary)
WHERE NOT EXISTS (SELECT 1 FROM products);
