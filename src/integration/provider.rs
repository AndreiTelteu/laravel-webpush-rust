use ::laravel::config::{Config, Env};
use ::laravel::container::Registrar;
use ::laravel::foundation::ServiceProvider;

use crate::client::WebPushClient;
use crate::integration::config::WebPushConfig;

/// Registers the `webpush` config section, the `push_subscriptions` migration, a [`WebPushClient`]
/// singleton and the `webpush:vapid` command. The `webpush` channel needs no registration.
///
/// ```ignore
/// Application::configure().with_providers(|providers| {
///     providers.add(laravel_webpush::WebPushServiceProvider);
/// })
/// ```
///
/// Then run `laravel migrate` and `laravel webpush:vapid`. Resolve the client anywhere with
/// `laravel::resolve::<WebPushClient>().await?` or `Inject<WebPushClient>`. The keys are read when
/// the client is first resolved, so an application without them still boots.
#[derive(Debug, Clone, Copy, Default)]
pub struct WebPushServiceProvider;

::laravel::db::migrations!(fn migrations = "database/migrations");

impl ServiceProvider for WebPushServiceProvider {
    fn config(&self, config: &mut Config, env: &Env) {
        config.discover(env!("CARGO_CRATE_NAME"), env);
    }

    fn register(&self, app: &mut Registrar) {
        app.migrations().add(migrations());

        app.singleton(async |app| {
            let config = app.config();
            let settings = config
                .section::<WebPushConfig>()
                .client_config(&config.app.url, &config.app.base_path)?;

            Ok(WebPushClient::new(settings)?)
        });

        app.discover(env!("CARGO_CRATE_NAME"));
    }
}
