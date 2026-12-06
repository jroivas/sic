/* A global initialized twice in one unit is an error, as GCC's "redefinition
   of": the second initializer was silently dropped. A tentative definition
   (no initializer) and an extern declaration may repeat it. */
int g;
int g = 1;
extern int g;
int g = 2;
int main(void) { return g; }
