// NEO x AI Windows — titik masuk biner (logika di lib.rs).
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    neoxai_windows_lib::run();
}
