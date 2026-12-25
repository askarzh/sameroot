node_home="${SAMEROOT_HOME:-$HOME/.sameroot}"
install_directory="$HOME/.local/bin"
path_of_the_caller="$PATH"
PATH="$PATH:$install_directory:$HOME/.cargo/bin"
export PATH

has_all_programs() {
  command -v sameroot >/dev/null 2>&1 &&
    command -v samerootd >/dev/null 2>&1 &&
    command -v sameroot-mcp >/dev/null 2>&1
}

node_answers() {
  sameroot status >/dev/null 2>&1
}
