/* VirtuMera: original deterministic grid puzzle, no libc or external assets.
 * Terrain and replay are volatile so the guest actually runs the game logic.
 * One puzzle goal: collect every star, avoid walls, and reach G.
 */
extern void game_write(const volatile unsigned char *p, unsigned long n);

static volatile unsigned char terrain[48] =
    "########"
    "#..*...#"
    "#.##...#"
    "#...**.#"
    "#...#G.#"
    "########";
static volatile unsigned char replay[8] = "RRDRDDRD";
static volatile unsigned char frame[128] = "VirtuMera turn=0 score=0\n";
static const unsigned char solved[] = "Solved: all stars collected.\n";
static const unsigned char failed[] = "Puzzle unfinished.\n";

static __attribute__((noinline))
void render(unsigned turn, unsigned score, int player)
{
    unsigned i;
    unsigned out = 25u;
    frame[15] = (unsigned char)('0' + turn);
    frame[23] = (unsigned char)('0' + score);
    for (i = 0; i < 48u; ++i) {
        unsigned char tile = terrain[i];
        if ((int)i == player)
            tile = '@';
        frame[out] = tile;
        out += 1;
        if ((i & 7u) == 7u) {
            frame[out] = '\n';
            out += 1;
        }
    }
    frame[out] = '\n';
    out += 1;
    game_write(frame, out);
}

unsigned workload(void)
{
    int player = 9; /* row 1, column 1 */
    unsigned score = 0;
    unsigned turn;
    render(0, score, player);

    for (turn = 0; turn < 8u; ++turn) {
        unsigned char move = replay[turn];
        int next = player;
        if (move == 'R')
            next += 1;
        else if (move == 'L')
            next -= 1;
        else if (move == 'D')
            next += 8;
        else if (move == 'U')
            next -= 8;

        if (next >= 0 && next < 48) {
            unsigned char tile = terrain[next];
            if (tile != '#') {
                player = next;
                if (tile == '*') {
                    terrain[next] = '.';
                    score += 1;
                }
            }
        }
        render(turn + 1, score, player);
    }
    if (player == 37 && score == 3u) {
        game_write(solved, sizeof solved - 1);
        return 0;
    }
    game_write(failed, sizeof failed - 1);
    return 1;
}
