<?php
declare(strict_types=1);

use Demo\Clock;
use Fixture\Title;

require dirname(__DIR__).'/vendor/autoload.php';

header('Content-Type: application/json');
echo json_encode(['slug' => Title::slug('PatchRocket Fixture'), 'timezone' => Clock::timezone()], JSON_THROW_ON_ERROR);
