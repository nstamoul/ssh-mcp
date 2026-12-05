vault {
  address = "https://vault.nstam.eu"
}
auto_auth {
  method "approle" {
    mount_path = "auth/approle"
    config = {
      role_id_file_path = "/etc/home-ssh-mcp/sign-auth/role_id"
      secret_id_file_path = "/etc/home-ssh-mcp/sign-auth/secret_id"
      remove_secret_id_file_after_reading = false
    }
  }
  sink "file" {
    config = {
      path = "/run/home-ssh-mcp-vault/token"
      mode = 0400
    }
  }
}
