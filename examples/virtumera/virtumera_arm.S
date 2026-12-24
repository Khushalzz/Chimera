/* Original freestanding AArch64 VirtuMera replay.
 * Same board/moves as virtumera.c; mutable guest terrain and frame generation.
 * It is independently authored assembly, NOT an AArch64 C compiler output.
 */
.text
.global _start
_start:
    adrp x19, terrain
    add x19, x19, :lo12:terrain
    adrp x20, replay
    add x20, x20, :lo12:replay
    adrp x21, frame
    add x21, x21, :lo12:frame
    movz w22, #9
    movz w23, #0
    movz w24, #0
    bl render
game_loop:
    add x11, x20, x24
    ldrb w9, [x11]
    mov w10, w22
    cmp w9, #82              // R
    b.ne try_left
    add w10, w10, #1
    b checked_move
try_left:
    cmp w9, #76              // L
    b.ne try_down
    sub w10, w10, #1
    b checked_move
try_down:
    cmp w9, #68              // D
    b.ne try_up
    add w10, w10, #8
    b checked_move
try_up:
    cmp w9, #85              // U
    b.ne checked_move
    sub w10, w10, #8
checked_move:
    // Unsigned bound also rejects negative 32-bit indices.
    cmp w10, #48
    b.hs turn_done
    add x11, x19, x10
    ldrb w12, [x11]
    cmp w12, #35             // '#'
    b.eq turn_done
    mov w22, w10
    cmp w12, #42             // '*'
    b.ne turn_done
    movz w12, #46            // '.'
    strb w12, [x11]
    add w23, w23, #1
turn_done:
    add w24, w24, #1
    bl render
    cmp w24, #8
    b.ne game_loop
    cmp w22, #37
    b.ne game_failed
    cmp w23, #3
    b.ne game_failed
    adrp x0, solved
    add x0, x0, :lo12:solved
    movz x1, #29             // checked length of solved literal
    bl game_write
    movz x0, #0
    b exit_guest
game_failed:
    adrp x0, failed
    add x0, x0, :lo12:failed
    movz x1, #19             // checked length of failed literal
    bl game_write
    movz x0, #1
exit_guest:
    movz x8, #93
    svc #0

/* x19 terrain, x21 mutable frame; w22 player, w23 score, w24 turn.
 * Render each tile from terrain and overlay the live player. Use local
 * scratch registers only; preserve persistent game state across writes.
 */
render:
    sub sp, sp, #16
    str x30, [sp, #8]
    add w9, w24, #48
    strb w9, [x21, #15]
    add w9, w23, #48
    strb w9, [x21, #23]
    movz w10, #0             // terrain index
    movz w11, #25            // frame output offset
    movz w14, #0             // column
render_loop:
    add x12, x19, x10
    ldrb w13, [x12]
    cmp w10, w22
    b.ne tile_ready
    movz w13, #64            // '@'
tile_ready:
    add x12, x21, x11
    strb w13, [x12]
    add w11, w11, #1
    add w10, w10, #1
    add w14, w14, #1
    cmp w14, #8
    b.ne row_pending
    add x12, x21, x11
    movz w13, #10
    strb w13, [x12]
    add w11, w11, #1
    movz w14, #0
row_pending:
    cmp w10, #48
    b.ne render_loop
    add x12, x21, x11
    movz w13, #10
    strb w13, [x12]
    add w11, w11, #1
    mov x0, x21
    mov x1, x11
    bl game_write
    ldr x30, [sp, #8]
    add sp, sp, #16
    ret

/* AAPCS64 x0=buf, x1=len. Only the Linux stdout write service. */
game_write:
    mov x2, x1
    mov x1, x0
    movz x0, #1
    movz x8, #64
    svc #0
    ret

.data
.balign 16
terrain:
    .ascii "########"
    .ascii "#..*...#"
    .ascii "#.##...#"
    .ascii "#...**.#"
    .ascii "#...#G.#"
    .ascii "########"
replay:
    .ascii "RRDRDDRD"
.balign 16
frame:
    .ascii "VirtuMera turn=0 score=0\n"
    .space 128-25
.section .rodata
solved:
    .ascii "Solved: all stars collected.\n"
.if (. - solved) != 29
    .error "solved message length changed"
.endif
failed:
    .ascii "Puzzle unfinished.\n"
.if (. - failed) != 19
    .error "failed message length changed"
.endif
.section .note.GNU-stack,"",%progbits
