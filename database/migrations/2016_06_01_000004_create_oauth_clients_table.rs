use laravel::db::AnyTransaction;

pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("oauth_clients", |table| {
            table.uuid("id").primary();
            table.nullable_morphs("owner");
            table.string("name");
            table.string("secret").nullable();
            table.string("provider").nullable();
            table.text("redirect_uris");
            table.text("grant_types");
            table.boolean("revoked");
            table.timestamps();
        })
        .await
}
