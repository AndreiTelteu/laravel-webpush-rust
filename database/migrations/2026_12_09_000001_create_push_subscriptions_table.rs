use laravel::db::Transaction;

pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    let table = crate::integration::WebPushConfig::current().table;

    tx.schema()
        .create(&table, |blueprint| {
            blueprint.id();
            // The owner's morph name (`user`) and integer key, like the PHP package's `morphs`.
            blueprint.string("subscribable_type");
            blueprint.foreign_id("subscribable_id");
            // Push services such as Microsoft WNS exceed 500 characters. ASCII keeps the unique
            // index within the MySQL and MariaDB key length.
            blueprint
                .string("endpoint")
                .length(crate::PushSubscription::ENDPOINT_MAX_LENGTH)
                .charset("ascii")
                .unique();
            blueprint.string("public_key").nullable();
            blueprint.string("auth_token").nullable();
            blueprint.string("content_encoding").nullable();
            blueprint.timestamps();

            blueprint
                .index(["subscribable_type", "subscribable_id"])
                .name(format!("{table}_subscribable_morph_idx"));
        })
        .await
}
