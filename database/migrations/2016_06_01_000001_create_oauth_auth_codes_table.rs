use laravel::db::AnyTransaction;

pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("oauth_auth_codes", |table| {
            table.char("id").length(80).primary();
            table.foreign_id("user_id").index();
            table.foreign_uuid("client_id");
            table.text("scopes").nullable();
            table.boolean("revoked");
            table.date_time("expires_at").nullable();
        })
        .await
}
