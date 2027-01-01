/* tslint:disable */
/* eslint-disable */

export class OversightWasmEngine {
    free(): void;
    [Symbol.dispose](): void;
    constructor();
    reset_baseline(): void;
    reset_to_baseline(): void;
    /**
     * Run guarded online retraining (replay reservoir + L2 anchoring +
     * holdout gate + undo ring) and hot-swap via ArcSwap.
     */
    retrain_normal_flow(features_json: string): string;
    run_demo_host_audit(): string;
    set_sensitivity(preset: string): void;
    simulate_attack(kind: string): void;
    tick_demo(): string;
    undo_last_retrain(): boolean;
}

export type InitInput = RequestInfo | URL | Response | BufferSource | WebAssembly.Module;

export interface InitOutput {
    readonly memory: WebAssembly.Memory;
    readonly __wbg_oversightwasmengine_free: (a: number, b: number) => void;
    readonly oversightwasmengine_new: (a: number) => void;
    readonly oversightwasmengine_reset_baseline: (a: number, b: number) => void;
    readonly oversightwasmengine_reset_to_baseline: (a: number, b: number) => void;
    readonly oversightwasmengine_retrain_normal_flow: (a: number, b: number, c: number, d: number) => void;
    readonly oversightwasmengine_run_demo_host_audit: (a: number, b: number) => void;
    readonly oversightwasmengine_set_sensitivity: (a: number, b: number, c: number) => void;
    readonly oversightwasmengine_simulate_attack: (a: number, b: number, c: number) => void;
    readonly oversightwasmengine_tick_demo: (a: number, b: number) => void;
    readonly oversightwasmengine_undo_last_retrain: (a: number) => number;
    readonly __wbindgen_externrefs: WebAssembly.Table;
    readonly __wbindgen_add_to_stack_pointer: (a: number) => number;
    readonly __wbindgen_export: (a: number) => void;
    readonly __wbindgen_export2: (a: number, b: number) => number;
    readonly __wbindgen_export3: (a: number, b: number, c: number, d: number) => number;
    readonly __wbindgen_export4: (a: number, b: number, c: number) => void;
    readonly __wbindgen_start: () => void;
}

export type SyncInitInput = BufferSource | WebAssembly.Module;

/**
 * Instantiates the given `module`, which can either be bytes or
 * a precompiled `WebAssembly.Module`.
 *
 * @param {{ module: SyncInitInput }} module - Passing `SyncInitInput` directly is deprecated.
 *
 * @returns {InitOutput}
 */
export function initSync(module: { module: SyncInitInput } | SyncInitInput): InitOutput;

/**
 * If `module_or_path` is {RequestInfo} or {URL}, makes a request and
 * for everything else, calls `WebAssembly.instantiate` directly.
 *
 * @param {{ module_or_path: InitInput | Promise<InitInput> }} module_or_path - Passing `InitInput` directly is deprecated.
 *
 * @returns {Promise<InitOutput>}
 */
export default function __wbg_init (module_or_path?: { module_or_path: InitInput | Promise<InitInput> } | InitInput | Promise<InitInput>): Promise<InitOutput>;
