FROM php:8.3-apache

# PostgreSQL client headers and pg_config are required to compile PHP's
# pgsql and pdo_pgsql extensions in the official PHP image.
RUN apt-get update \
    && apt-get install -y --no-install-recommends libpq-dev \
    && docker-php-ext-install pgsql pdo_pgsql \
    && apt-get purge -y --auto-remove libpq-dev \
    && rm -rf /var/lib/apt/lists/*

COPY . /var/www/html/
RUN chown -R www-data:www-data /var/www/html
