use laravel::db::Transaction;

pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("oauth_access_tokens", |table| {
            table.char("id").length(80).primary();
            table.foreign_id("user_id").nullable().index();
            table.foreign_uuid("client_id");
            table.string("name").nullable();
            table.text("scopes").nullable();
            table.boolean("revoked");
            table.timestamps();
            table.date_time("expires_at").nullable();
        })
        .await
}
