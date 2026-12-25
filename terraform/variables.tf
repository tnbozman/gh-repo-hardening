variable "config_file" {
  description = "Path to the repository list and policy. Tests point this at a fixture."
  type        = string
  default     = "../config/repos.json"
}

variable "github_base_url" {
  description = "GitHub API base URL. Tests point this at a local fake server."
  type        = string
  default     = "https://api.github.com/"
}
