FROM php:7.4-apache

# Enable mysqli extension
RUN docker-php-ext-install mysqli

# Copy vulnerable application
COPY src/ /var/www/html/

# Set permissions
RUN chown -R www-data:www-data /var/www/html
RUN chmod -R 755 /var/www/html

# Enable Apache rewrite module
RUN a2enmod rewrite

EXPOSE 80
