/* Not MariaDB Connector/C: the names and values internal/binlib reads from one, written for these tests. */
const char client_text[] = "3.4.11";
const char server_text[] = "10.8.8";
const char *mariadb_get_infov(int server) { return server ? server_text : client_text; }
int mariadb_connection(void) { return 1; }
unsigned long mysql_get_client_version(void) { return 30411; }
