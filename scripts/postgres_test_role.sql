-- Настройка отдельной тестовой БД и ограниченной роли PostgreSQL для интеграционных тестов.
-- Выполнять от имени администратора PostgreSQL (например, postgres).
-- Роль isp_test_user имеет права ТОЛЬКО на создание временных схем в isp_test_db
-- и не имеет доступа к рабочей БД (isp_db) и схеме public.

-- 1. Создать ограниченную роль (замените пароль перед использованием):
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'isp_test_user') THEN
        CREATE ROLE isp_test_user LOGIN PASSWORD 'CHANGE_ME_TEST_PASSWORD'
            NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION;
    END IF;
END
$$;

-- 2. Создать отдельную тестовую базу данных (выполните отдельно, если БД ещё не создана):
-- CREATE DATABASE isp_test_db;

-- 3. Запретить доступ тестовой роли к рабочей базе (если isp_db существует):
-- REVOKE ALL ON DATABASE isp_db FROM isp_test_user;

-- 4. Подключитесь к isp_test_db (c isp_test_db) и выдайте минимальные права:
GRANT CONNECT, CREATE ON DATABASE isp_test_db TO isp_test_user;
REVOKE CREATE ON SCHEMA public FROM isp_test_user;
