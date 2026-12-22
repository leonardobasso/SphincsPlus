import org.codeberg.leonardobasso.sphincsplus.fors.FORS
import org.codeberg.leonardobasso.sphincsplus.hash.HashInterface
import hash.sha.Sha2r
import hash.sha.Sha2s
import hash.shake.Shake256r
import hash.shake.Shake256s
import org.codeberg.leonardobasso.sphincsplus.utils.classes.Address
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.Arguments
import org.junit.jupiter.params.provider.MethodSource
import java.util.stream.Stream
import kotlin.random.Random
import kotlin.random.nextUBytes
import kotlin.test.assertContentEquals

@OptIn(ExperimentalUnsignedTypes::class)
class ForsTest {


    @ParameterizedTest(name = "FORS sign test - {0} {1}")
    @MethodSource("provideFORSConfigurations")
    fun `FORS sign test`(hash: String, variant: String) {

        val n: Int
        val height: Int
        val layers: Int
        val a: Int
        val k: Int
        when (variant) {
            "128s" -> {
                n = 16; height = 63; layers = 7; a = 12; k = 14
            }

            "128f" -> {
                n = 16; height = 66; layers = 22; a = 6; k = 33
            }

            "192s" -> {
                n = 24; height = 63; layers = 7; a = 14; k = 17
            }

            "192f" -> {
                n = 24; height = 66; layers = 22; a = 8; k = 33
            }

            "256s" -> {
                n = 32; height = 64; layers = 8; a = 14; k = 22
            }

            "256f" -> {
                n = 32; height = 68; layers = 17; a = 9; k = 35
            }

            else -> throw IllegalArgumentException("$variant does not exist")
        }
        val hash: HashInterface = when (hash) {
            "Sha2 robust" -> Sha2r(n, height, layers, k, a)
            "Sha2 simple" -> Sha2s(n, height, layers, k, a)
            "Shake256 robust" -> Shake256r(n, height, layers, k, a)
            "Shake256 simple" -> Shake256s(n, height, layers, k, a)
            else -> throw IllegalArgumentException("$hash does not exist")
        }
        val mLen = (a * k + 7) / 8

        val fors = FORS(k.toUInt(), a, n.toUInt(), hash)
        

        val message = Random.nextUBytes(mLen)
        val skSeed = Random.nextUBytes(n)
        val pkSeed = Random.nextUBytes(n)
        val address = Address()
        address.address = Random.nextUBytes(32)
        address.setTypeAndClear(3u)


        val pk = fors.pkGen(skSeed, pkSeed, address)
        val sign = fors.sign(message, pkSeed, skSeed, address)
        val pk2 = fors.pkFromSign(sign, message, pkSeed, address)

        assertContentEquals(pk, pk2, "${pk.contentToString()} is not equal to ${pk2.contentToString()}")

    }

    companion object {
        @JvmStatic
        fun provideFORSConfigurations(): Stream<Arguments> {
            val hashes = listOf("Sha2 robust", "Sha2 simple", "Shake256 robust", "Shake256 simple")
            val variants = listOf("128s", "128f", "192s", "192f", "256s", "256f")

            val combinations = hashes.flatMap { hash ->
                variants.map { variant -> Arguments.of(hash, variant) }
            }

            return combinations.stream()
        }
    }

}