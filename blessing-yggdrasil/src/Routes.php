<?php

declare(strict_types=1);

namespace BlessingYggdrasil;

use Illuminate\Routing\Router;

final class Routes
{
    public const NAME = 'blessing-yggdrasil.';

    public static function register(Router $router): void
    {
        $router->group(['prefix' => 'api/yggdrasil', 'as' => self::NAME, 'middleware' => 'api'], static function (Router $router): void {
            $router->get('/', [Gateway::class, 'handle'])->name('metadata');
            foreach (['authenticate', 'refresh', 'validate', 'invalidate', 'signout'] as $action) {
                $router->post('authserver/'.$action, [Gateway::class, 'handle'])->name($action);
            }
            $root = 'sessionserver/session/minecraft/';
            $router->post($root.'join', [Gateway::class, 'handle'])->name('join');
            $router->get($root.'hasJoined', [Gateway::class, 'handle'])->name('hasJoined');
            $router->get($root.'profile/{uuid}', [Gateway::class, 'handle'])->where('uuid', '[0-9A-Fa-f]{32}')->name('profile');
            $router->post('api/profiles/minecraft', [Gateway::class, 'handle'])->name('names');
            $router->get('textures/{source}/{digest}', [Gateway::class, 'handle'])
                ->where(['source' => '[0-9a-f]{64}', 'digest' => '[0-9a-f]{64}'])->name('texture');
        });
    }
}
