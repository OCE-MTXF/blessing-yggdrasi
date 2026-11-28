<?php

declare(strict_types=1);

use App\Events\ConfigureRoutes;
use App\Services\Textures\TextureReferences;
use BlessingYggdrasil\Profiles;
use BlessingYggdrasil\Routes;
use Illuminate\Contracts\Events\Dispatcher;
use Illuminate\Foundation\Application;

return static function (Application $app, Dispatcher $events): void {
    $app->singleton(Profiles::class, static fn (Application $app) => new Profiles(
        $app->make(TextureReferences::class), $app->storagePath('yggdrasil/signing.pem'),
    ));
    $events->listen(ConfigureRoutes::class, static function (ConfigureRoutes $event): void {
        Routes::register($event->router);
    });
};
