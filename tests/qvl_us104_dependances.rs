use auth::testing::{DatabaseError, connect_database};

#[tokio::test]
async fn une_uri_mongo_sans_nom_de_base_est_refusee() {
    match connect_database("mongodb://localhost:27017").await {
        Err(DatabaseError::MissingDatabaseName) => {}
        Err(autre) => panic!("erreur inattendue : {autre:?}"),
        Ok(_) => panic!("uri sans nom de base acceptee a tort"),
    }
}
