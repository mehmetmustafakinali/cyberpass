<?php

use CodeIgniter\Router\RouteCollection;

/**
 * @var RouteCollection $routes
 */
$routes->get('/', 'Home::index');
$routes->post('/api/ask-tutor', 'AiController::ask');
// XAMPP gibi alt klasörlerde çalışan sistemler için alternatif yollar
$routes->post('(:any)/api/ask-tutor', 'AiController::ask');
$routes->post('(:any)/(:any)/api/ask-tutor', 'AiController::ask');

// CORS (Preflight) istekleri için genel izin
$routes->options('(:any)', static function () {
    return response()->setStatusCode(200);
});
