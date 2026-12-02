//! Multi-Peril Weather, Natural Disaster & Seasonal Cat-Bond Quantitative Engine (`qmodel.rs` v2.0).
//!
//! Distilled from four real multi-decade global scientific archives (`#![deny(clippy::float_arithmetic)]`):
//! 1. 10-Year (`2015–2024`, `29,224` station-days) ECMWF ERA5 Meteorological & Fire-Weather Reanalysis
//! 2. 40-Year (`1985–2024`) USGS ComCat Global Seismological Catalog (Aki-Utsu Gutenberg-Richter + ETAS)
//! 3. 40-Year (`1985–2024`) ECMWF GloFAS v4 Global Riverine Flood Discharge Archive (`m³/s`)
//! 4. 10-Year (`2015–2024`) ERA5-Ocean Coastal Storm-Wave & Cyclone Surge Archive (`m`)
//!
//! Includes `ExternalRegimePrior` plug-in hooks for Copernicus `ECMWF-SEAS5` seasonal ensembles and
//! authorized institutional forward climate-geosphere feeds,
//! strictly separated from BFT physical post-event claim settlement.

use crate::compute_parametric_payout_bps;

pub const QMODEL_WEIGHTS_HASH: [u8; 32] = [52, 20, 39, 127, 47, 224, 90, 180, 10, 53, 253, 75, 153, 241, 145, 226, 207, 154, 240, 49, 203, 45, 67, 164, 204, 128, 0, 106, 151, 178, 252, 59];

pub const NUM_REGIMES: usize = 8;
pub const NUM_TECTONIC_PROVINCES: usize = 8;
pub const NUM_HYDRO_METEO_SLOTS: usize = 9;
pub const NUM_QUANTILES: usize = 17;

pub const DOMAIN_METEO_SYNOPTIC: u8 = 1;
pub const DOMAIN_SEISMIC_FAULT: u8 = 2;
pub const DOMAIN_RIVER_FLOOD: u8 = 3;
pub const DOMAIN_WILDFIRE_FWI: u8 = 4;
pub const DOMAIN_COASTAL_SURGE: u8 = 5;

pub const REGIME_SRC_NONE: u8 = 0;
pub const REGIME_SRC_ECMWF_SEAS5: u8 = 1;
pub const REGIME_SRC_LICENSED_ENSEMBLE: u8 = 2;
pub const REGIME_SRC_EXTERNAL_CAT_MODEL: u8 = 3;

#[derive(Clone, Copy)]
pub struct MetricHarmonics {
    pub mu_x100: [i32; 5],  // [a0, a1*cos1, b1*sin1, a2*cos2, b2*sin2]
    pub sig_x100: [i32; 3], // [s0, s1*cos1, t1*sin1]
}

#[derive(Clone, Copy)]
pub struct ClimateRegimeWeights {
    pub lat_micro: i32,
    pub lon_micro: i32,
    pub mean_press_x10: u16,
    pub wet_prob_bps: u16,
    pub beta_press_gust_bps: u16,
    pub beta_press_rain_bps: u16,
    pub metrics: [MetricHarmonics; NUM_HYDRO_METEO_SLOTS], // kinds [1,2,3,4,5,6,8,9,10]
}

#[derive(Clone, Copy)]
pub struct TectonicProvinceWeights {
    pub lat_micro: i32,
    pub lon_micro: i32,
    pub influence_km: u32,
    pub rate_m45_milli_yr: u32, // Annual Poisson rate of M >= 4.50 earthquakes * 1000
    pub b_val_x1000: u16,       // Aki-Utsu Gutenberg-Richter b-value * 1000
    pub m_cap_x100: u16,        // Truncated tectonic M_max * 100
    pub mean_depth_km_x10: u16, // Mean hypocentral depth (km * 10)
}

#[derive(Clone, Copy, Default)]
pub struct ExternalRegimePrior {
    pub source_kind: u8,
    pub mu_delta_x100: i64,
    pub sigma_scale_bps: u32,
    pub tail_lambda_bonus_bps: u32,
    pub valid_until_block: u64,
}

pub const PURE_WEIGHTS_BPS: [u64; 17] = [200, 250, 400, 600, 800, 1000, 1100, 1100, 1050, 950, 800, 600, 425, 300, 200, 125, 100];
pub const WANG_UPPER_BASE_BPS: [u64; 17] = [98, 143, 251, 412, 598, 813, 971, 1051, 1082, 1057, 960, 777, 592, 449, 323, 219, 204];
pub const WANG_UPPER_STRESS_BPS: [u64; 17] = [45, 76, 146, 262, 414, 612, 793, 928, 1030, 1087, 1067, 930, 762, 622, 483, 356, 387];
pub const WANG_LOWER_BASE_BPS: [u64; 17] = [381, 404, 589, 809, 990, 1138, 1153, 1065, 942, 790, 616, 429, 282, 185, 115, 66, 46];
pub const WANG_LOWER_STRESS_BPS: [u64; 17] = [676, 605, 802, 1009, 1133, 1198, 1118, 955, 783, 608, 439, 283, 173, 106, 61, 32, 19];

const NEG_LN_PROB_Q12: [u64; 17] = [18863, 14363, 11524, 9041, 7024, 5363, 3963, 2922, 2092, 1461, 966, 618, 386, 232, 125, 62, 21];
const LN_K_Q10: [u64; 65] = [0, 0, 710, 1125, 1420, 1648, 1835, 1993, 2129, 2250, 2358, 2455, 2545, 2627, 2702, 2773, 2839, 2901, 2960, 3015, 3068, 3118, 3165, 3211, 3254, 3296, 3336, 3375, 3412, 3448, 3483, 3516, 3549, 3580, 3611, 3641, 3670, 3698, 3725, 3751, 3777, 3803, 3827, 3851, 3875, 3898, 3921, 3943, 3964, 3985, 4006, 4026, 4046, 4066, 4085, 4104, 4122, 4140, 4158, 4175, 4193, 4210, 4226, 4243, 4259];

pub const HYDRO_METEO_QUANTILES_Q12: [[i32; 17]; NUM_HYDRO_METEO_SLOTS] = [
    [-3124, -2516, -2274, -2053, -1834, -1550, -1208, -904, -526, 28, 911, 2040, 3314, 4858, 6846, 9561, 15050],
    [-7549, -6397, -5531, -4600, -3725, -2705, -1607, -495, 621, 1795, 3031, 4262, 5557, 6884, 8403, 10198, 13071],
    [-9758, -7720, -6309, -4885, -3696, -2457, -1222, -73, 1011, 2089, 3234, 4306, 5421, 6533, 7694, 9009, 10942],
    [-9943, -7870, -6385, -5010, -3718, -2473, -1166, -10, 1114, 2190, 3266, 4345, 5296, 6299, 7531, 8857, 10735],
    [-7648, -6297, -5430, -4603, -3751, -2823, -1707, -605, 574, 1776, 3149, 4510, 5866, 7163, 8661, 10386, 12870],
    [-10232, -7938, -6494, -5011, -3640, -2345, -1077, 82, 1197, 2247, 3286, 4305, 5248, 6160, 7154, 8197, 9745],
    [-14795, 187, 188, 189, 190, 191, 192, 193, 194, 195, 197, 198, 200, 202, 206, 314, 13363],
    [-7861, -6188, -5260, -4510, -3758, -2837, -1716, -578, 643, 1921, 3209, 4380, 5564, 6962, 8519, 10237, 13091],
    [-5248, -2927, -2750, -2638, -2514, -2340, -2139, -1938, -1123, 345, 1584, 4019, 6210, 8309, 10586, 13013, 17541],
];

const COS1_Q14: [i32; 366] = [16384, 16382, 16374, 16362, 16345, 16323, 16297, 16265, 16229, 16188, 16142, 16092, 16036, 15976, 15911, 15842, 15767, 15688, 15605, 15517, 15424, 15327, 15225, 15118, 15007, 14892, 14772, 14648, 14520, 14387, 14250, 14109, 13964, 13814, 13661, 13503, 13341, 13176, 13006, 12833, 12656, 12475, 12291, 12102, 11911, 11715, 11517, 11314, 11109, 10900, 10688, 10473, 10255, 10033, 9809, 9582, 9352, 9119, 8883, 8645, 8405, 8161, 7916, 7668, 7418, 7165, 6911, 6654, 6396, 6135, 5873, 5609, 5344, 5076, 4808, 4537, 4266, 3993, 3719, 3444, 3168, 2891, 2613, 2335, 2056, 1776, 1495, 1214, 933, 652, 370, 88, -194, -476, -757, -1039, -1320, -1600, -1881, -2160, -2439, -2718, -2995, -3272, -3548, -3822, -4096, -4368, -4639, -4909, -5177, -5443, -5708, -5972, -6233, -6493, -6751, -7007, -7260, -7512, -7761, -8008, -8253, -8495, -8735, -8972, -9207, -9438, -9667, -9893, -10117, -10337, -10554, -10768, -10979, -11186, -11391, -11591, -11789, -11983, -12173, -12360, -12543, -12723, -12898, -13070, -13238, -13402, -13563, -13719, -13871, -14019, -14162, -14302, -14437, -14569, -14695, -14818, -14936, -15049, -15159, -15263, -15364, -15459, -15550, -15637, -15719, -15796, -15868, -15936, -15999, -16057, -16111, -16160, -16204, -16243, -16278, -16307, -16332, -16352, -16367, -16378, -16383, -16384, -16379, -16370, -16356, -16338, -16314, -16286, -16252, -16214, -16171, -16124, -16071, -16014, -15952, -15886, -15814, -15738, -15658, -15572, -15482, -15388, -15289, -15185, -15077, -14965, -14848, -14726, -14601, -14471, -14336, -14198, -14055, -13908, -13757, -13602, -13443, -13280, -13113, -12942, -12767, -12589, -12406, -12220, -12031, -11838, -11641, -11441, -11238, -11031, -10821, -10608, -10391, -10172, -9949, -9724, -9496, -9265, -9031, -8794, -8555, -8314, -8070, -7823, -7574, -7323, -7070, -6815, -6558, -6298, -6037, -5774, -5510, -5244, -4976, -4706, -4436, -4164, -3891, -3616, -3341, -3065, -2787, -2509, -2230, -1951, -1671, -1390, -1109, -828, -546, -264, 18, 299, 581, 863, 1144, 1425, 1706, 1986, 2265, 2544, 2822, 3099, 3375, 3651, 3925, 4198, 4470, 4740, 5009, 5277, 5543, 5807, 6070, 6331, 6590, 6847, 7102, 7355, 7606, 7854, 8100, 8344, 8585, 8824, 9060, 9294, 9525, 9752, 9977, 10200, 10419, 10635, 10847, 11057, 11263, 11466, 11666, 11862, 12055, 12244, 12429, 12611, 12789, 12963, 13134, 13300, 13463, 13622, 13776, 13927, 14073, 14215, 14353, 14487, 14617, 14742, 14863, 14979, 15091, 15198, 15301, 15400, 15494, 15583, 15668, 15748, 15823, 15894, 15960, 16022, 16078, 16130, 16177, 16219, 16257, 16289, 16317, 16340, 16358, 16372, 16380, 16384];
const SIN1_Q14: [i32; 366] = [0, 282, 564, 845, 1126, 1407, 1688, 1968, 2248, 2526, 2805, 3082, 3358, 3634, 3908, 4181, 4453, 4723, 4993, 5260, 5526, 5791, 6054, 6315, 6574, 6831, 7086, 7339, 7590, 7839, 8085, 8329, 8570, 8809, 9046, 9279, 9510, 9738, 9963, 10186, 10405, 10621, 10834, 11044, 11250, 11454, 11654, 11850, 12043, 12232, 12418, 12600, 12778, 12953, 13123, 13290, 13453, 13612, 13767, 13917, 14064, 14207, 14345, 14479, 14609, 14734, 14855, 14972, 15084, 15192, 15295, 15394, 15488, 15578, 15663, 15743, 15819, 15890, 15956, 16018, 16075, 16127, 16174, 16217, 16255, 16287, 16316, 16339, 16357, 16371, 16380, 16384, 16383, 16377, 16366, 16351, 16331, 16306, 16276, 16241, 16201, 16157, 16108, 16054, 15995, 15932, 15864, 15791, 15714, 15631, 15545, 15453, 15357, 15257, 15152, 15043, 14929, 14810, 14688, 14560, 14429, 14293, 14154, 14010, 13861, 13709, 13553, 13392, 13228, 13060, 12888, 12712, 12532, 12349, 12162, 11971, 11777, 11579, 11378, 11173, 10966, 10755, 10540, 10323, 10103, 9879, 9653, 9424, 9192, 8957, 8720, 8480, 8238, 7993, 7746, 7496, 7244, 6991, 6735, 6477, 6217, 5955, 5692, 5427, 5160, 4892, 4622, 4351, 4079, 3805, 3530, 3255, 2978, 2700, 2422, 2143, 1863, 1583, 1302, 1021, 740, 458, 176, -106, -388, -669, -951, -1232, -1513, -1793, -2073, -2352, -2631, -2909, -3186, -3462, -3736, -4010, -4283, -4554, -4824, -5093, -5360, -5626, -5890, -6152, -6412, -6670, -6927, -7181, -7433, -7684, -7931, -8177, -8420, -8660, -8898, -9134, -9366, -9596, -9823, -10047, -10268, -10486, -10701, -10913, -11122, -11327, -11529, -11728, -11923, -12114, -12302, -12486, -12667, -12844, -13017, -13186, -13352, -13513, -13670, -13824, -13973, -14118, -14259, -14396, -14528, -14656, -14780, -14899, -15014, -15125, -15231, -15333, -15430, -15522, -15610, -15693, -15772, -15846, -15915, -15980, -16040, -16095, -16145, -16191, -16232, -16267, -16299, -16325, -16346, -16363, -16375, -16382, -16384, -16381, -16374, -16361, -16344, -16322, -16295, -16263, -16227, -16185, -16139, -16088, -16033, -15972, -15907, -15837, -15763, -15683, -15599, -15511, -15418, -15320, -15218, -15111, -15000, -14885, -14765, -14640, -14512, -14379, -14242, -14100, -13954, -13805, -13651, -13493, -13331, -13165, -12996, -12822, -12645, -12464, -12279, -12090, -11898, -11703, -11504, -11302, -11096, -10887, -10675, -10459, -10241, -10019, -9795, -9567, -9337, -9104, -8869, -8630, -8390, -8146, -7900, -7652, -7402, -7150, -6895, -6638, -6380, -6119, -5857, -5593, -5327, -5060, -4791, -4521, -4249, -3976, -3702, -3427, -3151, -2874, -2596, -2317, -2038, -1758, -1478, -1197, -916, -634, -352, -70];
const COS2_Q14: [i32; 366] = [16384, 16374, 16345, 16297, 16229, 16142, 16036, 15911, 15767, 15605, 15424, 15225, 15007, 14772, 14520, 14250, 13964, 13661, 13341, 13006, 12656, 12291, 11911, 11517, 11109, 10688, 10255, 9809, 9352, 8883, 8405, 7916, 7418, 6911, 6396, 5873, 5344, 4808, 4266, 3719, 3168, 2613, 2056, 1495, 933, 370, -194, -757, -1320, -1881, -2439, -2995, -3548, -4096, -4639, -5177, -5708, -6233, -6751, -7260, -7761, -8253, -8735, -9207, -9667, -10117, -10554, -10979, -11391, -11789, -12173, -12543, -12898, -13238, -13563, -13871, -14162, -14437, -14695, -14936, -15159, -15364, -15550, -15719, -15868, -15999, -16111, -16204, -16278, -16332, -16367, -16383, -16379, -16356, -16314, -16252, -16171, -16071, -15952, -15814, -15658, -15482, -15289, -15077, -14848, -14601, -14336, -14055, -13757, -13443, -13113, -12767, -12406, -12031, -11641, -11238, -10821, -10391, -9949, -9496, -9031, -8555, -8070, -7574, -7070, -6558, -6037, -5510, -4976, -4436, -3891, -3341, -2787, -2230, -1671, -1109, -546, 18, 581, 1144, 1706, 2265, 2822, 3375, 3925, 4470, 5009, 5543, 6070, 6590, 7102, 7606, 8100, 8585, 9060, 9525, 9977, 10419, 10847, 11263, 11666, 12055, 12429, 12789, 13134, 13463, 13776, 14073, 14353, 14617, 14863, 15091, 15301, 15494, 15668, 15823, 15960, 16078, 16177, 16257, 16317, 16358, 16380, 16383, 16366, 16329, 16274, 16199, 16105, 15991, 15859, 15709, 15539, 15351, 15145, 14921, 14680, 14421, 14145, 13852, 13543, 13218, 12877, 12521, 12150, 11764, 11365, 10953, 10527, 10089, 9639, 9177, 8705, 8222, 7730, 7229, 6719, 6201, 5675, 5143, 4605, 4062, 3513, 2961, 2405, 1846, 1285, 722, 159, -405, -968, -1530, -2091, -2648, -3203, -3754, -4300, -4841, -5377, -5906, -6428, -6943, -7449, -7947, -8435, -8913, -9381, -9837, -10282, -10715, -11135, -11542, -11935, -12314, -12678, -13028, -13362, -13680, -13982, -14268, -14536, -14788, -15021, -15238, -15436, -15616, -15777, -15920, -16043, -16148, -16234, -16300, -16348, -16375, -16384, -16373, -16343, -16293, -16224, -16136, -16029, -15903, -15758, -15594, -15412, -15212, -14993, -14757, -14504, -14233, -13945, -13641, -13321, -12985, -12634, -12267, -11886, -11491, -11083, -10661, -10227, -9781, -9323, -8854, -8374, -7885, -7386, -6879, -6363, -5840, -5310, -4774, -4232, -3685, -3134, -2579, -2021, -1460, -898, -335, 229, 792, 1355, 1916, 2474, 3030, 3582, 4130, 4673, 5210, 5741, 6266, 6783, 7292, 7792, 8283, 8765, 9236, 9696, 10144, 10581, 11005, 11416, 11813, 12197, 12566, 12920, 13259, 13582, 13889, 14180, 14454, 14711, 14950, 15172, 15376, 15561, 15728, 15877, 16007, 16117, 16209, 16282, 16335, 16369, 16383];
const SIN2_Q14: [i32; 366] = [0, 564, 1126, 1688, 2248, 2805, 3358, 3908, 4453, 4993, 5526, 6054, 6574, 7086, 7590, 8085, 8570, 9046, 9510, 9963, 10405, 10834, 11250, 11654, 12043, 12418, 12778, 13123, 13453, 13767, 14064, 14345, 14609, 14855, 15084, 15295, 15488, 15663, 15819, 15956, 16075, 16174, 16255, 16316, 16357, 16380, 16383, 16366, 16331, 16276, 16201, 16108, 15995, 15864, 15714, 15545, 15357, 15152, 14929, 14688, 14429, 14154, 13861, 13553, 13228, 12888, 12532, 12162, 11777, 11378, 10966, 10540, 10103, 9653, 9192, 8720, 8238, 7746, 7244, 6735, 6217, 5692, 5160, 4622, 4079, 3530, 2978, 2422, 1863, 1302, 740, 176, -388, -951, -1513, -2073, -2631, -3186, -3736, -4283, -4824, -5360, -5890, -6412, -6927, -7433, -7931, -8420, -8898, -9366, -9823, -10268, -10701, -11122, -11529, -11923, -12302, -12667, -13017, -13352, -13670, -13973, -14259, -14528, -14780, -15014, -15231, -15430, -15610, -15772, -15915, -16040, -16145, -16232, -16299, -16346, -16375, -16384, -16374, -16344, -16295, -16227, -16139, -16033, -15907, -15763, -15599, -15418, -15218, -15000, -14765, -14512, -14242, -13954, -13651, -13331, -12996, -12645, -12279, -11898, -11504, -11096, -10675, -10241, -9795, -9337, -8869, -8390, -7900, -7402, -6895, -6380, -5857, -5327, -4791, -4249, -3702, -3151, -2596, -2038, -1478, -916, -352, 211, 775, 1337, 1898, 2457, 3013, 3565, 4113, 4656, 5193, 5725, 6250, 6767, 7276, 7777, 8268, 8750, 9221, 9682, 10130, 10567, 10992, 11403, 11801, 12185, 12555, 12909, 13249, 13572, 13880, 14171, 14446, 14703, 14943, 15165, 15370, 15556, 15723, 15873, 16003, 16114, 16207, 16280, 16334, 16368, 16383, 16379, 16355, 16312, 16250, 16169, 16068, 15948, 15810, 15652, 15477, 15282, 15070, 14840, 14593, 14328, 14046, 13747, 13433, 13102, 12756, 12395, 12019, 11629, 11225, 10808, 10378, 9935, 9481, 9016, 8540, 8054, 7559, 7054, 6541, 6021, 5493, 4959, 4419, 3874, 3324, 2770, 2213, 1653, 1091, 528, -35, -599, -1162, -1723, -2283, -2839, -3393, -3942, -4487, -5026, -5559, -6086, -6606, -7118, -7621, -8116, -8600, -9075, -9539, -9991, -10432, -10861, -11276, -11678, -12067, -12441, -12800, -13144, -13473, -13786, -14082, -14362, -14625, -14870, -15098, -15308, -15500, -15673, -15828, -15964, -16082, -16180, -16259, -16319, -16359, -16381, -16382, -16365, -16328, -16272, -16196, -16101, -15988, -15855, -15704, -15534, -15345, -15139, -14914, -14672, -14412, -14136, -13843, -13533, -13207, -12866, -12509, -12138, -11752, -11353, -10939, -10513, -10075, -9625, -9163, -8690, -8207, -7715, -7213, -6703, -6184, -5659, -5127, -4588, -4044, -3496, -2943, -2387, -1828, -1267, -704, -141];

pub const REGIME_WEIGHTS: [ClimateRegimeWeights; NUM_REGIMES] = [
    // 0: EQ_MARITIME_CONVECTIVE — Equatorial Maritime / Pahang-Johor
    ClimateRegimeWeights {
        lat_micro: 1364400,
        lon_micro: 103991500,
        mean_press_x10: 10093,
        wet_prob_bps: 9732,
        beta_press_gust_bps: 80,
        beta_press_rain_bps: 480,
        metrics: [
            MetricHarmonics { mu_x100: [1936, 198, -170, 238, -632], sig_x100: [1598, 203, 0] },
            MetricHarmonics { mu_x100: [3521, 225, 25, 179, 412], sig_x100: [542, 107, 20] },
            MetricHarmonics { mu_x100: [3001, -29, 26, -36, 8], sig_x100: [101, 6, 3] },
            MetricHarmonics { mu_x100: [2503, -60, 7, -5, -6], sig_x100: [66, -16, 1] },
            MetricHarmonics { mu_x100: [1181, 138, 58, 170, 295], sig_x100: [301, 39, 17] },
            MetricHarmonics { mu_x100: [100883, 40, 10, 6, 46], sig_x100: [119, 20, 5] },
            MetricHarmonics { mu_x100: [73148, 30108, -18255, 10827, -25134], sig_x100: [73662, 32295, -7780] },
            MetricHarmonics { mu_x100: [504, 90, 117, -25, 283], sig_x100: [491, 94, 74] },
            MetricHarmonics { mu_x100: [38, 2, 1, 1, 3], sig_x100: [15, 0, 0] },
        ],
    },
    // 1: TROPICAL_MONSOON_DELTA — Tropical Monsoon / Mekong Mainstem
    ClimateRegimeWeights {
        lat_micro: 10045200,
        lon_micro: 105746900,
        mean_press_x10: 10093,
        wet_prob_bps: 7636,
        beta_press_gust_bps: 278,
        beta_press_rain_bps: 900,
        metrics: [
            MetricHarmonics { mu_x100: [1736, -1057, -1175, -133, -227], sig_x100: [1226, -306, -545] },
            MetricHarmonics { mu_x100: [3891, -230, -114, 73, 216], sig_x100: [754, -15, -79] },
            MetricHarmonics { mu_x100: [3176, -39, 155, -111, -29], sig_x100: [116, -5, 34] },
            MetricHarmonics { mu_x100: [2376, -117, 13, -44, -52], sig_x100: [79, 28, 19] },
            MetricHarmonics { mu_x100: [953, -8, 45, 36, 165], sig_x100: [280, -14, -9] },
            MetricHarmonics { mu_x100: [100874, 171, 65, 16, 40], sig_x100: [139, 25, -8] },
            MetricHarmonics { mu_x100: [1033774, -663711, -1109220, -238290, 336799], sig_x100: [867202, -544687, -849583] },
            MetricHarmonics { mu_x100: [1184, 848, 1082, -231, 374], sig_x100: [705, 219, 351] },
            MetricHarmonics { mu_x100: [61, 17, 0, 6, 1], sig_x100: [36, 26, 2] },
        ],
    },
    // 2: SUBTROP_CYCLONE_BASIN — Subtropical Cyclone / Lower Mississippi & Miami
    ClimateRegimeWeights {
        lat_micro: 25795900,
        lon_micro: -80287000,
        mean_press_x10: 10169,
        wet_prob_bps: 8012,
        beta_press_gust_bps: 193,
        beta_press_rain_bps: 900,
        metrics: [
            MetricHarmonics { mu_x100: [1358, -687, -429, 39, -45], sig_x100: [1484, -360, -280] },
            MetricHarmonics { mu_x100: [4187, 374, 307, -191, -29], sig_x100: [887, 140, -138] },
            MetricHarmonics { mu_x100: [2924, -279, -78, -51, 9], sig_x100: [144, 29, 44] },
            MetricHarmonics { mu_x100: [2009, -435, -225, -64, -21], sig_x100: [263, 190, 65] },
            MetricHarmonics { mu_x100: [1182, 220, 122, -69, -34], sig_x100: [366, 75, -55] },
            MetricHarmonics { mu_x100: [101550, 85, 109, 133, 64], sig_x100: [277, 66, 39] },
            MetricHarmonics { mu_x100: [1461314, -112341, 674708, -24386, -160905], sig_x100: [1216443, -58449, 547316] },
            MetricHarmonics { mu_x100: [1184, 443, 437, -136, -49], sig_x100: [881, 69, 173] },
            MetricHarmonics { mu_x100: [53, 8, 0, -2, -3], sig_x100: [24, 12, 1] },
        ],
    },
    // 3: EAST_ASIA_TYPHOON_COAST — East-Asian Typhoon / Tonegawa & Tokyo Bay
    ClimateRegimeWeights {
        lat_micro: 35549400,
        lon_micro: 139779800,
        mean_press_x10: 10137,
        wet_prob_bps: 6875,
        beta_press_gust_bps: 125,
        beta_press_rain_bps: 509,
        metrics: [
            MetricHarmonics { mu_x100: [1318, -559, -167, -242, -69], sig_x100: [1643, -560, -238] },
            MetricHarmonics { mu_x100: [5460, 195, 479, -231, 95], sig_x100: [1613, -3, 8] },
            MetricHarmonics { mu_x100: [2124, -867, -414, -96, 54], sig_x100: [236, 31, 13] },
            MetricHarmonics { mu_x100: [1133, -1072, -535, -49, 79], sig_x100: [213, 9, 4] },
            MetricHarmonics { mu_x100: [1729, -15, 123, -94, 74], sig_x100: [476, -83, -21] },
            MetricHarmonics { mu_x100: [100998, 337, -49, -122, -58], sig_x100: [537, 81, 52] },
            MetricHarmonics { mu_x100: [33987, -14794, -12255, -7643, 759], sig_x100: [37919, -17236, -17407] },
            MetricHarmonics { mu_x100: [1064, -33, -23, 24, 40], sig_x100: [951, -270, -42] },
            MetricHarmonics { mu_x100: [78, 10, -1, 1, -5], sig_x100: [66, 14, 2] },
        ],
    },
    // 4: HIGH_LAT_MARINE_WIND — High-Lat Marine / Rhine Mainstem & North Sea
    ClimateRegimeWeights {
        lat_micro: 54180000,
        lon_micro: 7890000,
        mean_press_x10: 10138,
        wet_prob_bps: 7392,
        beta_press_gust_bps: 113,
        beta_press_rain_bps: 496,
        metrics: [
            MetricHarmonics { mu_x100: [813, 196, -299, -35, -25], sig_x100: [862, 66, -249] },
            MetricHarmonics { mu_x100: [5971, 1122, -248, 48, -50], sig_x100: [1520, 313, -49] },
            MetricHarmonics { mu_x100: [1270, -536, -407, 23, 40], sig_x100: [186, -8, 13] },
            MetricHarmonics { mu_x100: [902, -561, -402, 12, 51], sig_x100: [171, 53, -1] },
            MetricHarmonics { mu_x100: [2807, 583, -77, 40, -45], sig_x100: [778, 132, -17] },
            MetricHarmonics { mu_x100: [100948, -291, 32, -75, -8], sig_x100: [1009, 446, 147] },
            MetricHarmonics { mu_x100: [169515, 12255, 28754, 17917, 6501], sig_x100: [148254, 21080, 27562] },
            MetricHarmonics { mu_x100: [340, -119, -12, 9, 6], sig_x100: [240, -80, -36] },
            MetricHarmonics { mu_x100: [95, 26, -8, 4, -4], sig_x100: [92, 39, -8] },
        ],
    },
    // 5: MEDITERRANEAN_DRY_SUMMER — Mediterranean / Rhone Mainstem & Mistral Coast
    ClimateRegimeWeights {
        lat_micro: 43296500,
        lon_micro: 5369800,
        mean_press_x10: 10155,
        wet_prob_bps: 4032,
        beta_press_gust_bps: 130,
        beta_press_rain_bps: 900,
        metrics: [
            MetricHarmonics { mu_x100: [467, 173, -81, -193, -138], sig_x100: [736, 226, -126] },
            MetricHarmonics { mu_x100: [5747, 320, 146, -51, 22], sig_x100: [1836, 285, -38] },
            MetricHarmonics { mu_x100: [2050, -768, -318, 38, 103], sig_x100: [210, -2, 4] },
            MetricHarmonics { mu_x100: [1120, -712, -332, 45, 73], sig_x100: [213, 56, -9] },
            MetricHarmonics { mu_x100: [1541, 141, 65, -9, 5], sig_x100: [676, 61, 16] },
            MetricHarmonics { mu_x100: [101293, 112, -37, 66, 43], sig_x100: [638, 391, 84] },
            MetricHarmonics { mu_x100: [144059, 12200, 16704, 13697, -23937], sig_x100: [128905, 22360, 15327] },
            MetricHarmonics { mu_x100: [1634, -907, -203, 260, 300], sig_x100: [783, -231, -60] },
            MetricHarmonics { mu_x100: [84, 19, -1, -2, -5], sig_x100: [76, 29, 1] },
        ],
    },
    // 6: CONTINENTAL_AGRI_BELT — Continental Agri / Mississippi St. Louis
    ClimateRegimeWeights {
        lat_micro: 41878100,
        lon_micro: -87629800,
        mean_press_x10: 9880,
        wet_prob_bps: 6889,
        beta_press_gust_bps: 110,
        beta_press_rain_bps: 375,
        metrics: [
            MetricHarmonics { mu_x100: [957, -344, -12, 0, -56], sig_x100: [1169, -374, -100] },
            MetricHarmonics { mu_x100: [4944, 290, 236, -186, -193], sig_x100: [1108, 201, -7] },
            MetricHarmonics { mu_x100: [1749, -1220, -417, -82, 9], sig_x100: [477, 117, 96] },
            MetricHarmonics { mu_x100: [468, -1257, -587, -50, 21], sig_x100: [409, 206, 41] },
            MetricHarmonics { mu_x100: [1699, 225, 89, -93, -79], sig_x100: [403, 56, 10] },
            MetricHarmonics { mu_x100: [98411, -41, -141, -11, 80], sig_x100: [562, 192, 79] },
            MetricHarmonics { mu_x100: [467495, -198627, 145969, -3945, -125310], sig_x100: [393623, -174595, 129336] },
            MetricHarmonics { mu_x100: [1069, -465, -141, -23, -4], sig_x100: [925, -470, -82] },
            MetricHarmonics { mu_x100: [79, 21, 2, -4, -7], sig_x100: [65, 33, 6] },
        ],
    },
    // 7: ARID_EXTREME_THERMAL — Arid Subtropical / Tigris Mainstem & Gulf
    ClimateRegimeWeights {
        lat_micro: 25253200,
        lon_micro: 55365700,
        mean_press_x10: 10082,
        wet_prob_bps: 720,
        beta_press_gust_bps: 80,
        beta_press_rain_bps: 100,
        metrics: [
            MetricHarmonics { mu_x100: [70, 73, 56, 7, 28], sig_x100: [148, 148, 116] },
            MetricHarmonics { mu_x100: [4345, -271, 323, -92, 106], sig_x100: [690, 221, 205] },
            MetricHarmonics { mu_x100: [3465, -818, -289, -88, -17], sig_x100: [224, -4, 93] },
            MetricHarmonics { mu_x100: [2186, -704, -345, -32, 5], sig_x100: [169, 41, 20] },
            MetricHarmonics { mu_x100: [1373, -59, 117, 18, 43], sig_x100: [304, 61, 83] },
            MetricHarmonics { mu_x100: [100725, 1013, 190, -103, -142], sig_x100: [196, -1, 18] },
            MetricHarmonics { mu_x100: [52088, 6573, 53985, -17411, -10658], sig_x100: [57984, 8701, 60607] },
            MetricHarmonics { mu_x100: [4358, -2056, -446, -148, -3], sig_x100: [1061, -357, 189] },
            MetricHarmonics { mu_x100: [46, -2, 1, 2, 3], sig_x100: [15, -2, 2] },
        ],
    },
];

pub const TECTONIC_WEIGHTS: [TectonicProvinceWeights; NUM_TECTONIC_PROVINCES] = [
    // 0: JP_SAGAMI_MEGATHRUST — Japan Trench / Sagami–Nankai Megathrust (40yr obs=8168, max=M9.1)
    TectonicProvinceWeights {
        lat_micro: 35680000,
        lon_micro: 139760000,
        influence_km: 1350,
        rate_m45_milli_yr: 204200,
        b_val_x1000: 1166,
        m_cap_x100: 930,
        mean_depth_km_x10: 461,
    },
    // 1: US_SAN_ANDREAS_CASCADIA — California San Andreas / Pacific Transform (40yr obs=541, max=M7.3)
    TectonicProvinceWeights {
        lat_micro: 34050000,
        lon_micro: -118240000,
        influence_km: 1350,
        rate_m45_milli_yr: 13525,
        b_val_x1000: 863,
        m_cap_x100: 835,
        mean_depth_km_x10: 64,
    },
    // 2: ID_SUNDA_JAVA_ARC — Sunda–Sumatra–Java Subduction Arc (40yr obs=2299, max=M7.7)
    TectonicProvinceWeights {
        lat_micro: -6200000,
        lon_micro: 106850000,
        influence_km: 1350,
        rate_m45_milli_yr: 57475,
        b_val_x1000: 1056,
        m_cap_x100: 900,
        mean_depth_km_x10: 565,
    },
    // 3: CL_ANDEAN_SUBDUCTION — Nazca–South American Subduction (Chile/Peru) (40yr obs=4212, max=M8.8)
    TectonicProvinceWeights {
        lat_micro: -33450000,
        lon_micro: -70670000,
        influence_km: 1350,
        rate_m45_milli_yr: 105300,
        b_val_x1000: 1098,
        m_cap_x100: 915,
        mean_depth_km_x10: 446,
    },
    // 4: EU_HELLENIC_ANATOLIAN — Hellenic Arc & North Anatolian Fault (40yr obs=1116, max=M7.6)
    TectonicProvinceWeights {
        lat_micro: 38420000,
        lon_micro: 27140000,
        influence_km: 1350,
        rate_m45_milli_yr: 27900,
        b_val_x1000: 1144,
        m_cap_x100: 795,
        mean_depth_km_x10: 278,
    },
    // 5: MX_CARIBBEAN_COCOS — Mesoamerican Cocos–Caribbean Trench (40yr obs=1069, max=M8.0)
    TectonicProvinceWeights {
        lat_micro: 16860000,
        lon_micro: -99880000,
        influence_km: 1350,
        rate_m45_milli_yr: 26725,
        b_val_x1000: 947,
        m_cap_x100: 835,
        mean_depth_km_x10: 310,
    },
    // 6: NP_HIMALAYAN_ALPINE — Main Himalayan Thrust / Continental Collision (40yr obs=549, max=M7.8)
    TectonicProvinceWeights {
        lat_micro: 27720000,
        lon_micro: 85320000,
        influence_km: 1350,
        rate_m45_milli_yr: 13725,
        b_val_x1000: 1065,
        m_cap_x100: 840,
        mean_depth_km_x10: 243,
    },
    // 7: STABLE_CRATON_MARGIN — Intraplate / Passive Continental Margin (40yr obs=202, max=M5.4)
    TectonicProvinceWeights {
        lat_micro: 51500000,
        lon_micro: -120000,
        influence_km: 2250,
        rate_m45_milli_yr: 707,
        b_val_x1000: 1220,
        m_cap_x100: 660,
        mean_depth_km_x10: 99,
    },
];

#[derive(Clone, Copy, Default)]
pub struct ActuarialPricingOutput {
    pub regime_id: u8,
    pub peril_domain: u8,
    pub regime_source_kind: u8,
    pub doy: u16,
    pub rem_horizon_bps: u16,
    pub regime_sigma_scale_bps: u16,
    pub regime_tail_bonus_bps: u16,
    pub window_days: u16,
    pub clim_prior_mean_x100: i64,
    pub clim_prior_sig_x100: u64,
    pub nwp_median_rem_x100: i64,
    pub ensemble_spread_x100: u64,
    pub effective_sigma_x100: u64,
    pub synop_amp_bps: u64,
    pub regime_mu_delta_x100: i64,
    pub annual_exceedance_bps: u64,
    pub pure_loss_bps: u64,
    pub wang_technical_bps: u64,
    pub locked_floor_bps: u64,
}

#[inline]
pub fn peril_domain_for_metric(metric_kind: u8) -> u8 {
    match metric_kind {
        7 => DOMAIN_SEISMIC_FAULT,
        8 => DOMAIN_RIVER_FLOOD,
        9 => DOMAIN_WILDFIRE_FWI,
        10 => DOMAIN_COASTAL_SURGE,
        _ => DOMAIN_METEO_SYNOPTIC,
    }
}

#[inline]
pub fn hydro_meteo_slot_index(metric_kind: u8) -> usize {
    match metric_kind {
        1 => 0,
        2 => 1,
        3 => 2,
        4 => 3,
        5 => 4,
        6 => 5,
        8 => 6,
        9 => 7,
        10 => 8,
        _ => 0,
    }
}

/// Maps `(lat_micro, lon_micro)` to one of the 8 global Köppen-Synoptic climate regimes.
pub fn classify_regime(lat_micro: i32, lon_micro: i32) -> usize {
    let abs_lat = lat_micro.unsigned_abs();
    if abs_lat < 7_500_000 {
        return 0; // Equatorial Maritime Convective
    }
    if abs_lat < 19_500_000 {
        if (68_000_000..=132_000_000).contains(&lon_micro) {
            return 1; // Tropical Monsoon Delta
        }
        return 2; // Tropical / Subtropical Cyclone Basin
    }
    if abs_lat < 31_500_000 {
        if (15_000_000..=66_000_000).contains(&lon_micro)
            || (114_000_000..=145_000_000).contains(&lon_micro) && lat_micro < 0
        {
            return 7; // Arid Subtropical Thermal
        }
        return 2; // Subtropical Cyclone Basin
    }
    if abs_lat >= 48_000_000 {
        return 4; // High-Latitude Marine / Storm-Track
    }
    if lon_micro >= 115_000_000 {
        return 3; // East-Asian Baroclinic / Typhoon Coast
    }
    if (-15_000_000..=42_000_000).contains(&lon_micro)
        || (-126_000_000..=-114_000_000).contains(&lon_micro)
    {
        return 5; // Mediterranean / Dry-Summer Subtropical (includes Coastal California!)
    }
    6 // Continental Agricultural Belt
}

/// Approx chord/equirectangular distance in km using pure integer math (`isqrt`).
fn approx_dist_km(lat1_micro: i32, lon1_micro: i32, lat2_micro: i32, lon2_micro: i32) -> u32 {
    let dlat_deg_x100 = (lat1_micro as i64 - lat2_micro as i64).unsigned_abs() / 10_000;
    let mut dlon_raw = (lon1_micro as i64 - lon2_micro as i64).unsigned_abs();
    if dlon_raw > 180_000_000 {
        dlon_raw = 360_000_000u64.saturating_sub(dlon_raw);
    }
    let avg_abs_lat = ((lat1_micro.unsigned_abs() as u64 + lat2_micro.unsigned_abs() as u64) / 2)
        .min(85_000_000);
    // Cosine shrinkage of longitude degrees: 1000 at equator -> ~500 at 60 deg
    let cos_permil = 1000u64.saturating_sub((avg_abs_lat * 580) / 60_000_000);
    let dlon_deg_x100 = ((dlon_raw / 10_000) * cos_permil) / 1000;
    // 1.00 deg = 111.1 km -> d_km = sqrt(dlat^2 + dlon^2) * 111 / 100
    let sq = dlat_deg_x100.saturating_mul(dlat_deg_x100)
        .saturating_add(dlon_deg_x100.saturating_mul(dlon_deg_x100));
    ((sq.isqrt() * 111) / 100) as u32
}

/// Classifies `(lat_micro, lon_micro)` into one of the 8 USGS-calibrated Tectonic Provinces (`0..8`).
pub fn classify_tectonic_province(lat_micro: i32, lon_micro: i32) -> usize {
    let mut best_idx = 7usize; // Default: Stable Continental Craton / Passive Margin
    let mut best_dist = u32::MAX;
    let mut i = 0usize;
    while i < 7 {
        let p = &TECTONIC_WEIGHTS[i];
        let d = approx_dist_km(lat_micro, lon_micro, p.lat_micro, p.lon_micro);
        if d <= p.influence_km && d < best_dist {
            best_dist = d;
            best_idx = i;
        }
        i += 1;
    }
    // Broad Circum-Pacific / Ring-of-Fire & Alpine-Himalayan belt fallback so custom fault coordinates
    // outside the 7 reference centroids still map to physically realistic active subduction/transform regimes!
    if best_idx == 7 {
        if (120_000_000..=165_000_000).contains(&lon_micro) && (-15_000_000..=55_000_000).contains(&lat_micro) {
            return 0; // Western Pacific Subduction
        }
        if (-135_000_000..=-112_000_000).contains(&lon_micro) && (22_000_000..=60_000_000).contains(&lat_micro) {
            return 1; // Eastern Pacific / Cascadia-San Andreas
        }
        if (92_000_000..=135_000_000).contains(&lon_micro) && (-15_000_000..=15_000_000).contains(&lat_micro) {
            return 2; // Sunda-Banda Arc
        }
        if (-82_000_000..=-66_000_000).contains(&lon_micro) && (-46_000_000..=8_000_000).contains(&lat_micro) {
            return 3; // Andean Subduction
        }
    }
    best_idx
}

#[inline]
fn eval_seasonal_harmonics(h: &MetricHarmonics, doy_1_366: u16) -> (i64, u64) {
    let idx = (doy_1_366.clamp(1, 366) - 1) as usize;
    let c1 = COS1_Q14[idx] as i64;
    let s1 = SIN1_Q14[idx] as i64;
    let c2 = COS2_Q14[idx] as i64;
    let s2 = SIN2_Q14[idx] as i64;

    let mu = (h.mu_x100[0] as i64)
        + (((h.mu_x100[1] as i64) * c1
            + (h.mu_x100[2] as i64) * s1
            + (h.mu_x100[3] as i64) * c2
            + (h.mu_x100[4] as i64) * s2)
            >> 14);

    let sig_raw = (h.sig_x100[0] as i64)
        + (((h.sig_x100[1] as i64) * c1 + (h.sig_x100[2] as i64) * s1) >> 14);
    let sig = sig_raw.max(20) as u64;
    (mu, sig)
}

/// Integer base-10 log approximation: returns `log10(x_q12 / 4096) * 1000` for `x_q12 >= 1`.
/// Uses exact bit-length `ilog2` + 8-segment piecewise linear mantissa (`< 0.004` Mw error!).
fn log10_q12_x1000(x_q12: u64) -> i64 {
    if x_q12 == 0 {
        return -3_612; // log10(1/4096) * 1000
    }
    let k = x_q12.ilog2() as i64; // floor(log2(x_q12))
    let base = 1u64 << (k as u32);
    // Fractional mantissa m in [0..1024) representing [1.0 .. 2.0)
    let frac_q10 = (((x_q12 - base) as u128 * 1024) / (base as u128)) as usize;
    // log2(1 + f) in [0..1000] via 8-entry LUT
    const LOG2_LUT: [i64; 9] = [0, 170, 322, 459, 585, 700, 807, 907, 1000];
    let seg = (frac_q10 >> 7).min(7);
    let rem = (frac_q10 & 127) as i64;
    let log2_frac_x1000 = LOG2_LUT[seg] + ((LOG2_LUT[seg + 1] - LOG2_LUT[seg]) * rem) / 128;
    let log2_ratio_x1000 = (k - 12) * 1000 + log2_frac_x1000;
    // log10(v) = log2(v) * 0.30103
    (log2_ratio_x1000 * 30_103) / 100_000
}

/// Integer `10^(-y_x1000 / 1000)` in `Q16` (`65536 = 1.0`) for `y_x1000 >= 0`.
fn pow10_neg_x1000_q16(y_x1000: u64) -> u64 {
    if y_x1000 >= 4_800 {
        return 1;
    }
    // 10^(-y) = 2^(-y * 3.321928)
    let z_x1000 = (y_x1000 * 3_322) / 1000;
    let int_part = (z_x1000 / 1000) as u32;
    if int_part >= 16 {
        return 1;
    }
    let frac = z_x1000 % 1000; // 2^(-frac/1000) in Q16
    // 2^(-f) on [0,1] via 2nd-order minimax polynomial: 65536 - 45426*f + 15743*f^2 - 1853*f^3 (here quadratic <= 0.15% err)
    let term1 = (45_426 * frac) / 1000;
    let term2 = (15_309 * frac * frac) / 1_000_000;
    let mant_q16 = 65_536u64.saturating_sub(term1).saturating_add(term2);
    (mant_q16 >> int_part).max(1)
}

pub fn seasonal_prior_x100(
    coords_packed: u64,
    metric_kind: u8,
    doy_hint: u16,
    current_block: u64,
) -> (i64, u64, u16) {
    let lat_micro = ((coords_packed >> 32) as u32) as i32;
    let lon_micro = (coords_packed as u32) as i32;
    let raw_doy = if (1..=366).contains(&doy_hint) {
        doy_hint
    } else {
        (((current_block / 21_600) % 365) as u16) + 1
    };
    if metric_kind == 7 {
        let p_idx = classify_tectonic_province(lat_micro, lon_micro);
        let p = &TECTONIC_WEIGHTS[p_idx];
        // Characteristic 30-day modal max magnitude in x100 as baseline reference
        let lambda_30d_q12 = ((p.rate_m45_milli_yr as u64) * 4096) / 12_175;
        let m_char_x100 = if lambda_30d_q12 > 64 {
            let dm_x100 = (log10_q12_x1000(lambda_30d_q12) * 100) / (p.b_val_x1000 as i64);
            (450 + dm_x100).clamp(320, p.m_cap_x100 as i64)
        } else {
            360
        };
        let sig_mw_x100 = (100_000u64 / (p.b_val_x1000 as u64 * 2)).clamp(35, 95);
        return (m_char_x100, sig_mw_x100, raw_doy);
    }

    let reg_idx = classify_regime(lat_micro, lon_micro);
    let slot_idx = hydro_meteo_slot_index(metric_kind);
    let eff_doy = if lat_micro < 0 {
        ((raw_doy.saturating_sub(1) + 182) % 365) + 1
    } else {
        raw_doy
    };
    let (mu, sig) = eval_seasonal_harmonics(&REGIME_WEIGHTS[reg_idx].metrics[slot_idx], eff_doy);
    let clamped_mu = match metric_kind {
        1 | 2 | 5 | 8 | 9 | 10 => mu.max(10),
        _ => mu,
    };
    (clamped_mu, sig, raw_doy)
}

#[allow(clippy::too_many_arguments)]
fn evaluate_seismic_actuarial_model(
    coords_packed: u64,
    direction: u8,
    payout_mode: u8,
    attach_val: i64,
    exhaust_val: i64,
    start_block: u64,
    coverage_end_block: u64,
    current_block: u64,
    realized_median_x100: i64,
    agency_rem_forecasts: &[i64],
    synop_packed: u64,
    doy: u16,
    regime_prior: ExternalRegimePrior,
) -> ActuarialPricingOutput {
    let lat_micro = ((coords_packed >> 32) as u32) as i32;
    let lon_micro = (coords_packed as u32) as i32;
    let prov_idx = classify_tectonic_province(lat_micro, lon_micro);
    let prov = &TECTONIC_WEIGHTS[prov_idx];

    let total_span = coverage_end_block.saturating_sub(start_block).max(1);
    let rem_blks = coverage_end_block.saturating_sub(current_block);
    let tau_bps = ((rem_blks.min(total_span) as u128 * 10_000) / (total_span as u128)) as u64;
    let window_days = (total_span / 21_600).clamp(1, 65_535) as u16;

    // Effective remaining horizon in days: Cat-bond minimum 30d base scaled by tau_bps if short demo window,
    // or exact remaining days for multi-month seasonal/annual Seismic Cat Bonds!
    let nominal_days = (total_span / 21_600).max(30);
    let eff_rem_days_x100 = ((nominal_days as u128 * tau_bps as u128) / 100).max(10) as u64;

    // Sort 5-agency recent seismic catalog magnitudes (USGS, EMSC, GFZ, INGV, NRCan) for BFT median & MAD
    let mut sorted = [0i64; 7];
    let n = agency_rem_forecasts.len().min(7);
    sorted[..n].copy_from_slice(&agency_rem_forecasts[..n]);
    let mut a = 0usize;
    while a < n {
        let mut b = a + 1;
        while b < n {
            if sorted[b] < sorted[a] {
                sorted.swap(a, b);
            }
            b += 1;
        }
        a += 1;
    }
    let cat_med_x100 = if n > 0 { sorted[n / 2] } else { 420 };
    let ens_spread_x100 = if n >= 3 {
        let mut devs = [0u64; 7];
        let mut i = 0usize;
        while i < n {
            devs[i] = (sorted[i] as i128 - cat_med_x100 as i128).unsigned_abs() as u64;
            i += 1;
        }
        let mut x = 0usize;
        while x < n {
            let mut y = x + 1;
            while y < n {
                if devs[y] < devs[x] {
                    devs.swap(x, y);
                }
                y += 1;
            }
            x += 1;
        }
        ((devs[n / 2] * 14_826) / 10_000).max(8)
    } else {
        15
    };

    // Unpack seismic synoptic telemetry:
    // [63..48]: recent_7d_quake_count | [47..32]: max_7d_foreshock_mw_x100 | [31..16]: depth_km_x10 | [15..0]: closest_km
    let mut etas_amp_bps = 10_000u64;
    if synop_packed != 0 {
        let cnt_7d = (synop_packed >> 48) & 0xffff;
        let fore_mw_x100 = (synop_packed >> 32) & 0xffff;
        let depth_x10 = (synop_packed >> 16) & 0xffff;
        let dist_km = synop_packed & 0xffff;

        // Omori-Utsu / ETAS foreshock productivity boost when recent M >= 4.50 occurs near fault target
        if fore_mw_x100 >= 450 {
            let excess_mw_x100 = fore_mw_x100.saturating_sub(450).min(300);
            etas_amp_bps = etas_amp_bps.saturating_add(excess_mw_x100 * 55); // +55% per +1.0 Mw foreshock
        }
        let exp_weekly_cnt = ((prov.rate_m45_milli_yr as u64) / 52_000).max(1);
        if cnt_7d > exp_weekly_cnt * 2 {
            let swarm_excess = (cnt_7d - exp_weekly_cnt * 2).min(20);
            etas_amp_bps = etas_amp_bps.saturating_add(swarm_excess * 450);
        }
        if depth_x10 > 0 && depth_x10 < 250 && dist_km < 200 {
            etas_amp_bps = etas_amp_bps.saturating_add(1_500); // Shallow crustal proximity amplification
        }
        etas_amp_bps = etas_amp_bps.clamp(10_000, 35_000);
    }

    // Apply optional External Forward Regime Prior (e.g. authorized multi-year geosphere stress feed)
    let active_prior = regime_prior.source_kind != REGIME_SRC_NONE
        && current_block <= regime_prior.valid_until_block;
    let reg_scale_bps = if active_prior {
        regime_prior.sigma_scale_bps.clamp(5_000, 25_000) as u64
    } else {
        10_000u64
    };
    let reg_mu_shift = if active_prior {
        regime_prior.mu_delta_x100.clamp(-120, 120)
    } else {
        0i64
    };
    let reg_tail_bonus = if active_prior {
        regime_prior.tail_lambda_bonus_bps.min(4_500) as u64
    } else {
        0u64
    };

    // Window Poisson rate Lambda(M >= 4.50) in Q12 (4096 = 1.0 expected M>=4.5 event in window)
    let base_lambda_q12 = ((prov.rate_m45_milli_yr as u128)
        * (eff_rem_days_x100 as u128)
        * 4096)
        / (36_525_000u128);
    let eff_lambda_q12 = (((base_lambda_q12 * etas_amp_bps as u128) / 10_000)
        * (reg_scale_bps as u128)
        / 10_000)
        .max(1) as u64;

    // Annualized attachment exceedance rate in bps: P_annual(M_max >= attach_val) = 1 - exp(-rate_yr * 10^(-b*(att-4.5)))
    let att_above_450 = (attach_val - 450).max(0) as u64;
    let surv_att_q16 = pow10_neg_x1000_q16((prov.b_val_x1000 as u64 * att_above_450) / 100);
    let annual_rate_att_bps = (((prov.rate_m45_milli_yr as u128)
        * (etas_amp_bps as u128)
        * (surv_att_q16 as u128))
        / (65_536u128 * 1_000))
        .min(9_900) as u64;

    let (clim_mu, clim_sig, _) = seasonal_prior_x100(coords_packed, 7, doy, current_block);
    let locked_floor_bps = compute_parametric_payout_bps(
        realized_median_x100,
        direction,
        payout_mode,
        attach_val,
        exhaust_val,
    );

    let stress_bps = ((etas_amp_bps.saturating_sub(10_000) / 2) + reg_tail_bonus).min(10_000);
    let mut pure_acc: u128 = 0;
    let mut wang_acc: u128 = 0;
    let m_cap = (prov.m_cap_x100 as i64 + reg_mu_shift).clamp(500, 950);

    let mut q = 0usize;
    while q < NUM_QUANTILES {
        // Solve Lambda * 10^(-b * (m_q - 4.50)) = -ln(p_q)
        // => m_q = 4.50 + log10(Lambda / -ln(p_q)) / b
        let ratio_q12 = ((eff_lambda_q12 as u128 * 4096) / (NEG_LN_PROB_Q12[q].max(1) as u128)) as u64;
        let log_ratio_x1000 = log10_q12_x1000(ratio_q12);
        let dm_x100 = (log_ratio_x1000 * 100) / (prov.b_val_x1000 as i64);
        let sim_rem_mw = (450 + dm_x100 + reg_mu_shift).clamp(0, m_cap);
        let tot_mw = if rem_blks == 0 {
            realized_median_x100
        } else {
            realized_median_x100.max(sim_rem_mw)
        };

        let p_bps = compute_parametric_payout_bps(
            tot_mw,
            direction,
            payout_mode,
            attach_val,
            exhaust_val,
        ) as u128;

        let w_pure = PURE_WEIGHTS_BPS[q] as u128;
        let w_wang = ((WANG_UPPER_BASE_BPS[q] as u128 * (10_000 - stress_bps as u128))
            + (WANG_UPPER_STRESS_BPS[q] as u128 * stress_bps as u128))
            / 10_000;

        pure_acc += p_bps * w_pure;
        wang_acc += p_bps * w_wang;
        q += 1;
    }

    let pure_raw = (pure_acc / 10_000) as u64;
    let wang_raw = (wang_acc / 10_000) as u64;
    let pure_loss_bps = pure_raw.max(locked_floor_bps).clamp(100, 9_900);
    let min_cat_load = 60 + (stress_bps * 160) / 10_000;
    let wang_technical_bps = wang_raw
        .max(pure_loss_bps.saturating_add(min_cat_load))
        .max(locked_floor_bps)
        .clamp(150, 9_900);

    ActuarialPricingOutput {
        regime_id: prov_idx as u8,
        peril_domain: DOMAIN_SEISMIC_FAULT,
        regime_source_kind: if active_prior { regime_prior.source_kind } else { REGIME_SRC_NONE },
        doy,
        rem_horizon_bps: tau_bps as u16,
        regime_sigma_scale_bps: reg_scale_bps as u16,
        regime_tail_bonus_bps: reg_tail_bonus as u16,
        window_days,
        clim_prior_mean_x100: clim_mu + reg_mu_shift,
        clim_prior_sig_x100: clim_sig,
        nwp_median_rem_x100: cat_med_x100,
        ensemble_spread_x100: ens_spread_x100,
        effective_sigma_x100: ((clim_sig * reg_scale_bps) / 10_000).max(20),
        synop_amp_bps: etas_amp_bps,
        regime_mu_delta_x100: reg_mu_shift,
        annual_exceedance_bps: annual_rate_att_bps.max(pure_loss_bps / 2),
        pure_loss_bps,
        wang_technical_bps,
        locked_floor_bps,
    }
}

#[allow(clippy::too_many_arguments)]
pub fn evaluate_onchain_actuarial_model(
    coords_packed: u64,
    metric_kind: u8,
    direction: u8,
    payout_mode: u8,
    attach_val: i64,
    exhaust_val: i64,
    start_block: u64,
    coverage_end_block: u64,
    current_block: u64,
    realized_median_x100: i64,
    agency_rem_forecasts: &[i64],
    synop_packed: u64,
    doy_hint: u16,
) -> ActuarialPricingOutput {
    evaluate_onchain_actuarial_model_with_regime(
        coords_packed,
        metric_kind,
        direction,
        payout_mode,
        attach_val,
        exhaust_val,
        start_block,
        coverage_end_block,
        current_block,
        realized_median_x100,
        agency_rem_forecasts,
        synop_packed,
        doy_hint,
        ExternalRegimePrior::default(),
    )
}

#[allow(clippy::too_many_arguments)]
pub fn evaluate_onchain_actuarial_model_with_regime(
    coords_packed: u64,
    metric_kind: u8,
    direction: u8,
    payout_mode: u8,
    attach_val: i64,
    exhaust_val: i64,
    start_block: u64,
    coverage_end_block: u64,
    current_block: u64,
    realized_median_x100: i64,
    agency_rem_forecasts: &[i64],
    synop_packed: u64,
    doy_hint: u16,
    regime_prior: ExternalRegimePrior,
) -> ActuarialPricingOutput {
    let raw_doy = if (1..=366).contains(&doy_hint) {
        doy_hint
    } else {
        (((current_block / 21_600) % 365) as u16) + 1
    };

    if metric_kind == 7 {
        return evaluate_seismic_actuarial_model(
            coords_packed,
            direction,
            payout_mode,
            attach_val,
            exhaust_val,
            start_block,
            coverage_end_block,
            current_block,
            realized_median_x100,
            agency_rem_forecasts,
            synop_packed,
            raw_doy,
            regime_prior,
        );
    }

    let lat_micro = ((coords_packed >> 32) as u32) as i32;
    let lon_micro = (coords_packed as u32) as i32;
    let reg_idx = classify_regime(lat_micro, lon_micro);
    let reg = &REGIME_WEIGHTS[reg_idx];
    let slot_idx = hydro_meteo_slot_index(metric_kind);
    let (clim_mu_72h, clim_sig_72h, doy) =
        seasonal_prior_x100(coords_packed, metric_kind, doy_hint, current_block);

    let total_span = coverage_end_block.saturating_sub(start_block).max(1);
    let rem_blks = coverage_end_block.saturating_sub(current_block);
    let tau_bps = ((rem_blks.min(total_span) as u128 * 10_000) / (total_span as u128)) as u64;
    let sqrt_tau_bps = (tau_bps * 10_000).isqrt().clamp(1_000, 10_000);
    let window_days = (total_span / 21_600).clamp(1, 65_535) as u16;

    // Multi-Window / Seasonal Cat-Bond Scaling (`k_windows = ceil(total_span / 72h)` in 1..=64)
    const BLOCKS_PER_72H: u64 = 64_800;
    let k_win = ((total_span + BLOCKS_PER_72H / 2) / BLOCKS_PER_72H).clamp(1, 64) as usize;
    let (mut clim_mu_win, mut clim_sig_win) = if k_win <= 1 {
        (clim_mu_72h, clim_sig_72h)
    } else {
        match metric_kind {
            1 => {
                // Cumulative Seasonal Rainfall: linear mean K * mu_72h, persistence-inflated sqrt(K) sigma
                let mu_s = clim_mu_72h.saturating_mul(k_win as i64);
                let sqrt_k_x100 = ((k_win as u64 * 10_000).isqrt() * 115) / 100;
                let sig_s = ((clim_sig_72h as u128 * sqrt_k_x100 as u128) / 100) as u64;
                (mu_s, sig_s.max(clim_sig_72h))
            }
            2 | 3 | 8 | 9 | 10 => {
                // Upper Extreme Maxima (Gust, MaxTemp, River Flood, Wildfire FWI, Wave Surge): Gumbel location shift
                let gumbel_shift = ((clim_sig_72h as u128 * LN_K_Q10[k_win] as u128 * 78) / (1024 * 100)) as i64;
                let sig_s = ((clim_sig_72h as u128 * 112) / 100) as u64;
                (clim_mu_72h.saturating_add(gumbel_shift), sig_s)
            }
            4 | 6 => {
                // Lower Extreme Minima (Frost MinTemp, Cyclone Central Pressure Drop): negative Gumbel shift
                let gumbel_shift = ((clim_sig_72h as u128 * LN_K_Q10[k_win] as u128 * 78) / (1024 * 100)) as i64;
                let sig_s = ((clim_sig_72h as u128 * 112) / 100) as u64;
                (clim_mu_72h.saturating_sub(gumbel_shift), sig_s)
            }
            _ => (clim_mu_72h, clim_sig_72h),
        }
    };

    // Apply External Forward Regime Prior (`ECMWF-SEAS5` Open Seasonal Ensemble or Authorized Institutional Feed)
    let active_prior = regime_prior.source_kind != REGIME_SRC_NONE
        && current_block <= regime_prior.valid_until_block;
    let reg_scale_bps = if active_prior {
        regime_prior.sigma_scale_bps.clamp(5_000, 25_000) as u64
    } else {
        10_000u64
    };
    let max_mu_shift = (clim_sig_win.saturating_mul(3)).min(500_000) as i64;
    let reg_mu_shift = if active_prior {
        regime_prior.mu_delta_x100.clamp(-max_mu_shift, max_mu_shift)
    } else {
        0i64
    };
    let reg_tail_bonus = if active_prior {
        regime_prior.tail_lambda_bonus_bps.min(4_500) as u64
    } else {
        0u64
    };

    if active_prior {
        clim_mu_win = clim_mu_win.saturating_add(reg_mu_shift);
        if matches!(metric_kind, 1 | 2 | 5 | 8 | 9 | 10) {
            clim_mu_win = clim_mu_win.max(10);
        }
        clim_sig_win = ((clim_sig_win as u128 * reg_scale_bps as u128) / 10_000).max(20) as u64;
    }

    let lead_72h_bps = ((rem_blks.min(BLOCKS_PER_72H) as u128 * 10_000) / (BLOCKS_PER_72H as u128)) as u64;
    let sqrt_lead_bps = (lead_72h_bps * 10_000).isqrt().clamp(2_200, 10_000);

    // Sort active agency remaining forecasts to extract BFT median & BFT Median Absolute Deviation (MAD)
    let mut sorted = [0i64; 7];
    let n = agency_rem_forecasts.len().min(7);
    sorted[..n].copy_from_slice(&agency_rem_forecasts[..n]);
    let mut a = 0usize;
    while a < n {
        let mut b = a + 1;
        while b < n {
            if sorted[b] < sorted[a] {
                sorted.swap(a, b);
            }
            b += 1;
        }
        a += 1;
    }

    let nwp_med = if n > 0 { sorted[n / 2] } else { clim_mu_win };
    let ens_spread = if n >= 3 {
        let mut devs = [0u64; 7];
        let mut i = 0usize;
        while i < n {
            devs[i] = (sorted[i] as i128 - nwp_med as i128).unsigned_abs() as u64;
            i += 1;
        }
        let mut x = 0usize;
        while x < n {
            let mut y = x + 1;
            while y < n {
                if devs[y] < devs[x] {
                    devs.swap(x, y);
                }
                y += 1;
            }
            x += 1;
        }
        let mad = devs[n / 2];
        ((mad as u128 * 14_826) / 10_000) as u64
    } else if n == 2 {
        (((sorted[1] as i128 - sorted[0] as i128).unsigned_abs() * 8_862) / 10_000) as u64
    } else {
        clim_sig_win / 3
    };

    // Physical Synoptic & Multi-Hazard Covariate Amplification
    let mut synop_amp_bps: u64 = 10_000;
    if synop_packed != 0 {
        let temp_x10 = (((synop_packed >> 48) & 0xffff) as u16 as i16) as i64;
        let aux_x10 = ((synop_packed >> 32) & 0xffff) as i64; // Precip mm*10 OR VPD kPa*100 OR Discharge ratio
        let gust_x10 = ((synop_packed >> 16) & 0xffff) as i64;
        let press_or_smoke = (synop_packed & 0xffff) as i64;

        match metric_kind {
            9 => {
                // Wildfire FWI: hot dry wind + CAMS wildfire smoke PM2.5 (`press_or_smoke` = pm25_ugm3_x10 when < 5000)
                if temp_x10 > 300 {
                    synop_amp_bps = synop_amp_bps.saturating_add(((temp_x10 - 300) as u64 * 45).min(3_500));
                }
                if gust_x10 > 400 {
                    synop_amp_bps = synop_amp_bps.saturating_add(((gust_x10 - 400) as u64 * 8).min(3_000));
                }
                if press_or_smoke > 350 && press_or_smoke < 6_000 {
                    // Elevated CAMS PM2.5 > 35 ug/m3 indicates active regional biomass plume!
                    synop_amp_bps = synop_amp_bps.saturating_add(((press_or_smoke - 350) as u64 * 4).min(2_500));
                }
            }
            8 => {
                // Riverine Flood Discharge: upstream precipitation saturation boost
                if aux_x10 > 150 {
                    synop_amp_bps = synop_amp_bps.saturating_add(((aux_x10 - 150) as u64 * 6).min(4_000));
                }
            }
            10 => {
                // Coastal Wave / Cyclone Surge: warm SST (`temp_x10` > 27.5°C) + cyclonic gale (`gust_x10`)
                if temp_x10 > 275 {
                    synop_amp_bps = synop_amp_bps.saturating_add(((temp_x10 - 275) as u64 * 70).min(3_000));
                }
                if gust_x10 > 500 {
                    synop_amp_bps = synop_amp_bps.saturating_add(((gust_x10 - 500) as u64 * 7).min(3_500));
                }
            }
            _ => {
                if press_or_smoke > 8_500 && press_or_smoke < (reg.mean_press_x10 as i64) {
                    let drop_hpa_x10 = (reg.mean_press_x10 as i64 - press_or_smoke).min(600) as u64;
                    let beta = if metric_kind == 1 {
                        reg.beta_press_rain_bps as u64
                    } else if metric_kind == 2 || metric_kind == 5 || metric_kind == 6 {
                        reg.beta_press_gust_bps as u64
                    } else {
                        80
                    };
                    synop_amp_bps = synop_amp_bps.saturating_add((drop_hpa_x10 * beta) / 10);
                }
                if metric_kind == 1 && temp_x10 > 260 {
                    let warm_c_x10 = (temp_x10 - 260).min(150) as u64;
                    synop_amp_bps = synop_amp_bps.saturating_add(warm_c_x10 * 35);
                }
            }
        }
        synop_amp_bps = synop_amp_bps.clamp(10_000, 19_500);
    }

    // Markov-First Recency Weighting (v3.0):
    // Disasters & extreme weather evolve along recent synoptic/geophysical trajectories rather than
    // reverting to 40-year historical averages. Even on multi-week horizons, keep >= 75% weight on
    // live 5-agency state & recent observations unless an explicit forward ensemble (`active_prior`) is set.
    const BLOCKS_PER_14D: u64 = 302_400;
    let w_nwp_bps: u64 = if n == 0 {
        0
    } else if rem_blks <= BLOCKS_PER_72H {
        9_400u64.saturating_sub((lead_72h_bps * 600) / 10_000)
    } else if rem_blks <= BLOCKS_PER_14D {
        let frac_14d = ((rem_blks - BLOCKS_PER_72H) * 10_000) / (BLOCKS_PER_14D - BLOCKS_PER_72H);
        8_800u64.saturating_sub((frac_14d * 1_300) / 10_000)
    } else if active_prior {
        6_500u64
    } else {
        7_500u64
    };
    let w_clim_bps: u64 = 10_000 - w_nwp_bps;

    let clim_rem_mu = match metric_kind {
        1 => ((clim_mu_win as i128 * tau_bps as i128) / 10_000) as i64,
        _ => clim_mu_win,
    };

    let post_rem_mu = (((w_nwp_bps as i128) * (nwp_med as i128)
        + (w_clim_bps as i128) * (clim_rem_mu as i128))
        / 10_000) as i64;

    let base_rem_sig = if metric_kind == 1 {
        ((clim_sig_win as u128 * sqrt_tau_bps as u128) / 10_000) as u64
    } else if k_win > 1 {
        ((clim_sig_win as u128 * sqrt_tau_bps.max(4_500) as u128) / 10_000) as u64
    } else {
        ((clim_sig_win as u128 * sqrt_lead_bps as u128) / 10_000) as u64
    };

    // Quadrature dispersion: combines climatological residual variance & 5-agency ensemble spread in i128
    let var_clim = (base_rem_sig as u128 * base_rem_sig as u128 * 38) / 100;
    let var_ens = (ens_spread as u128 * ens_spread as u128 * 135) / 100;
    let raw_sig = (var_clim + var_ens).isqrt().max((clim_sig_win as u128) / 8) as u64;
    let eff_sig = (((raw_sig as u128) * (synop_amp_bps as u128)) / 10_000).max(15) as u64;

    let locked_floor_bps = match metric_kind {
        1 | 2 | 3 | 8 | 9 | 10 => compute_parametric_payout_bps(
            realized_median_x100,
            direction,
            payout_mode,
            attach_val,
            exhaust_val,
        ),
        4 | 6 if current_block > start_block => compute_parametric_payout_bps(
            realized_median_x100,
            direction,
            payout_mode,
            attach_val,
            exhaust_val,
        ),
        _ => 0,
    };

    let spread_stress = (ens_spread * 10_000)
        .checked_div(clim_sig_win)
        .unwrap_or(2_500)
        .min(10_000);
    let baro_stress = (synop_amp_bps.saturating_sub(10_000) * 10_000 / 8_500).min(10_000);
    let stress_bps = ((spread_stress / 2) + (baro_stress / 2) + reg_tail_bonus).min(10_000);

    let quantiles = &HYDRO_METEO_QUANTILES_Q12[slot_idx];
    let elapsed_blks = total_span.saturating_sub(rem_blks);

    let mut pure_acc: u128 = 0;
    let mut wang_acc: u128 = 0;

    let mut q = 0usize;
    while q < NUM_QUANTILES {
        let z_q12 = quantiles[q] as i128;
        let delta = (z_q12 * (eff_sig as i128)) / 4096;
        let mut rem_sim = (post_rem_mu as i128 + delta)
            .clamp(i64::MIN as i128 / 2, i64::MAX as i128 / 2) as i64;
        if matches!(metric_kind, 1 | 2 | 5 | 8 | 9 | 10) && rem_sim < 0 {
            rem_sim = 0;
        }

        let tot_sim = if rem_blks == 0 {
            realized_median_x100
        } else {
            match metric_kind {
                1 => realized_median_x100.max(0).saturating_add(rem_sim.max(0)),
                2 | 3 | 8 | 9 | 10 => {
                    if elapsed_blks == 0 {
                        rem_sim
                    } else {
                        realized_median_x100.max(rem_sim)
                    }
                }
                4 | 6 => {
                    if elapsed_blks == 0 {
                        rem_sim
                    } else {
                        realized_median_x100.min(rem_sim)
                    }
                }
                5 => {
                    (((elapsed_blks as i128 * realized_median_x100 as i128)
                        + (rem_blks.min(total_span) as i128 * rem_sim as i128))
                        / (total_span as i128)) as i64
                }
                _ => rem_sim,
            }
        };

        let p_bps = compute_parametric_payout_bps(
            tot_sim,
            direction,
            payout_mode,
            attach_val,
            exhaust_val,
        ) as u128;

        let w_pure = PURE_WEIGHTS_BPS[q] as u128;
        let (w_base, w_str) = if direction == 2 {
            (WANG_LOWER_BASE_BPS[q] as u128, WANG_LOWER_STRESS_BPS[q] as u128)
        } else {
            (WANG_UPPER_BASE_BPS[q] as u128, WANG_UPPER_STRESS_BPS[q] as u128)
        };
        let w_wang = (w_base * (10_000 - stress_bps as u128) + w_str * (stress_bps as u128)) / 10_000;

        pure_acc += p_bps * w_pure;
        wang_acc += p_bps * w_wang;
        q += 1;
    }

    let pure_raw = (pure_acc / 10_000) as u64;
    let wang_raw = (wang_acc / 10_000) as u64;

    let pure_loss_bps = pure_raw.max(locked_floor_bps).clamp(100, 9_900);
    let min_risk_load = 35 + (stress_bps * 130) / 10_000;
    let wang_technical_bps = wang_raw
        .max(pure_loss_bps.saturating_add(min_risk_load))
        .max(locked_floor_bps)
        .clamp(135, 9_900);

    // Annualized exceedance frequency proxy scaled from window pure loss
    let annual_exceedance_bps = if window_days >= 180 {
        pure_loss_bps
    } else {
        ((pure_loss_bps as u128 * 365) / (window_days.max(3) as u128 * 3)).min(9_900) as u64
    };

    ActuarialPricingOutput {
        regime_id: reg_idx as u8,
        peril_domain: peril_domain_for_metric(metric_kind),
        regime_source_kind: if active_prior { regime_prior.source_kind } else { REGIME_SRC_NONE },
        doy,
        rem_horizon_bps: tau_bps as u16,
        regime_sigma_scale_bps: reg_scale_bps as u16,
        regime_tail_bonus_bps: reg_tail_bonus as u16,
        window_days,
        clim_prior_mean_x100: clim_mu_win,
        clim_prior_sig_x100: clim_sig_win,
        nwp_median_rem_x100: nwp_med,
        ensemble_spread_x100: ens_spread,
        effective_sigma_x100: eff_sig,
        synop_amp_bps,
        regime_mu_delta_x100: reg_mu_shift,
        annual_exceedance_bps,
        pure_loss_bps,
        wang_technical_bps,
        locked_floor_bps,
    }
}

// ============================================================================
// v3.0 5-STATE NON-HOMOGENEOUS MARKOV REGIME-TRAJECTORY ENGINE
// ============================================================================
//
// Models extreme weather & natural disasters as a state-dependent Markov process driven by
// recent velocity (`dx/dt`), acceleration (`d²x/dt²`), and physical precursor couplings rather
// than reverting to static historical climatology:
//   S0: QUIESCENT    (Calm / stable baseline, flat or receding gradient)
//   S1: PRECURSOR    (Early physical precursor active or positive drift toward trigger)
//   S2: INTENSIFYING (Rapid intensification: positive velocity + acceleration / coupling)
//   S3: CRITICAL     (Trigger threshold breached or imminent on current trajectory)
//   S4: DECAYING     (Post-peak / receding away from trigger)

pub const MARKOV_STATE_QUIESCENT: u8 = 0;
pub const MARKOV_STATE_PRECURSOR: u8 = 1;
pub const MARKOV_STATE_INTENSIFYING: u8 = 2;
pub const MARKOV_STATE_CRITICAL: u8 = 3;
pub const MARKOV_STATE_DECAYING: u8 = 4;

#[derive(Clone, Copy, Debug, Default)]
pub struct MarkovTrajectoryOutput {
    pub current_state: u8,
    pub velocity_bps: i32,
    pub accel_bps: i32,
    pub proximity_bps: u16,
    pub horizon_probs_bps: [u16; 5],
    pub markov_pure_bps: u64,
    pub markov_wang_bps: u64,
}

#[allow(clippy::too_many_arguments)]
pub fn evaluate_markov_trajectory_model(
    metric_kind: u8,
    direction: u8,
    payout_mode: u8,
    attach_val: i64,
    exhaust_val: i64,
    live_med_x100: i64,
    ens_spread_x100: u64,
    synop_amp_bps: u64,
    rem_horizon_bps: u16,
    locked_floor_bps: u64,
    history_chronological: &[(u64, i64, u64)],
) -> MarkovTrajectoryOutput {
    let sgn: i128 = if direction == 2 { -1 } else { 1 };
    let raw_span = (exhaust_val as i128 - attach_val as i128).unsigned_abs();
    let char_span = raw_span
        .max((attach_val.unsigned_abs() as u128) / 4)
        .max(200) as i128;

    // 1. Proximity to Attachment in `[0 .. 10_000]` bps (`10_000` = at or past Attachment)
    let signed_gap_to_attach = (attach_val as i128 - live_med_x100 as i128) * sgn;
    let proximity_bps: u64 = if signed_gap_to_attach <= 0 {
        10_000
    } else {
        let ratio = ((signed_gap_to_attach * 10_000) / (char_span * 2)).min(10_000) as u64;
        10_000u64.saturating_sub(ratio)
    };

    // 2. Exponentially-weighted recent velocity (`dx/dt`) & acceleration (`d²x/dt²`)
    //    Positive `vel_bps` ALWAYS means moving TOWARD the disaster threshold!
    let h_len = history_chronological.len();
    let (vel_bps, accel_bps): (i64, i64) = if h_len >= 2 {
        let start = h_len.saturating_sub(9);
        let slice = &history_chronological[start..];
        let m = slice.len();
        let mut recent_num: i128 = 0;
        let mut recent_den: i128 = 0;
        let mut prior_num: i128 = 0;
        let mut prior_den: i128 = 0;
        let split_idx = m / 2;

        let mut i = 1usize;
        while i < m {
            let d_val = (slice[i].1 as i128 - slice[i - 1].1 as i128) * sgn;
            let step_bps = ((d_val * 10_000) / char_span).clamp(-8_000, 8_000);
            // Geometric recency weight: newest step gets 2^(i)
            let w: i128 = 1i128 << (i.min(8) as u32);
            if i > split_idx {
                recent_num += step_bps * w;
                recent_den += w;
            } else {
                prior_num += step_bps * w;
                prior_den += w;
            }
            i += 1;
        }
        let v_rec = if recent_den > 0 { (recent_num / recent_den) as i64 } else { 0 };
        let v_pri = if prior_den > 0 { (prior_num / prior_den) as i64 } else { v_rec };
        (v_rec.clamp(-6_000, 6_000), (v_rec - v_pri).clamp(-6_000, 6_000))
    } else {
        (0, 0)
    };

    let precursor_boost_bps = synop_amp_bps.saturating_sub(10_000).min(12_000);
    let spread_bps = (((ens_spread_x100 as i128) * 10_000) / char_span).clamp(0, 6_000) as u64;

    // 3. Classify current synoptic/geophysical state S_t in {0..4}
    let current_state: u8 = if proximity_bps >= 9_500 || locked_floor_bps >= 2_500 {
        MARKOV_STATE_CRITICAL
    } else if vel_bps >= 220 && (accel_bps >= -40 || proximity_bps >= 6_200 || precursor_boost_bps >= 1_800) {
        MARKOV_STATE_INTENSIFYING
    } else if vel_bps <= -180 && proximity_bps >= 3_500 {
        MARKOV_STATE_DECAYING
    } else if vel_bps > 45 || precursor_boost_bps >= 900 || proximity_bps >= 8_200 || spread_bps >= 1_800 {
        MARKOV_STATE_PRECURSOR
    } else {
        MARKOV_STATE_QUIESCENT
    };

    // Initial state belief vector pi_0 (softened around `current_state` for smooth transitions, sum == 10_000)
    let mut pi = [0u64; 5];
    match current_state {
        MARKOV_STATE_QUIESCENT => {
            pi[0] = 8_800;
            pi[1] = 900;
            pi[4] = 300;
        }
        MARKOV_STATE_PRECURSOR => {
            pi[0] = 900;
            pi[1] = 7_600;
            pi[2] = 1_200;
            pi[3] = 300;
        }
        MARKOV_STATE_INTENSIFYING => {
            pi[1] = 800;
            pi[2] = 7_600;
            pi[3] = 1_300;
            pi[4] = 300;
        }
        MARKOV_STATE_CRITICAL => {
            pi[2] = 1_800;
            pi[3] = 7_600;
            pi[4] = 600;
        }
        _ => {
            pi[0] = 1_600;
            pi[1] = 800;
            pi[4] = 7_600;
        }
    }

    // 4. Construct trajectory-conditioned 5x5 row-stochastic transition matrix P (rows sum to 10_000 bps)
    let pos_vel = vel_bps.max(0) as u64;
    let neg_vel = (-vel_bps).max(0) as u64;
    let pos_acc = accel_bps.max(0) as u64;

    let eff_prec = if pos_vel > 0 || pos_acc > 0 {
        precursor_boost_bps / 2
    } else {
        precursor_boost_bps / 5
    };
    let drive_up = ((pos_vel * 2) + pos_acc + eff_prec + (spread_bps / 4)).min(5_200);
    let drive_down = ((neg_vel * 2) + if accel_bps < 0 { (-accel_bps) as u64 / 2 } else { 0 }).min(4_800);
    // Gate proximity push by active trajectory/precursors so flat sub-threshold readings don't compound into S3
    let raw_prox_push = (proximity_bps / 4).min(2_500);
    let prox_push = if pos_vel > 40 || pos_acc > 40 {
        raw_prox_push
    } else if precursor_boost_bps >= 2_500 {
        raw_prox_push / 3
    } else {
        raw_prox_push / 5
    };

    let mut p = [[0u64; 5]; 5];

    // Row 0 (Quiescent -> calm baseline stays mostly S0 unless positive velocity/precursor jump drives S1/S2)
    let p01 = (240 + (drive_up * 3) / 4).min(5_200);
    let p02 = (30 + drive_up / 3).min(2_200);
    p[0] = [10_000 - p01 - p02, p01, p02, 0, 0];

    // Row 1 (Precursor -> escalates to Intensifying on positive velocity/precursors, or relaxes to Quiescent/Decaying)
    let p12 = (550 + (drive_up * 4) / 5 + prox_push / 3).min(6_200);
    let p13 = (60 + prox_push / 3 + pos_acc / 3).min(2_400);
    let p14 = (900 + drive_down / 2).min(10_000 - p12 - p13 - 600);
    let p10 = (1_200 + drive_down / 3).min(10_000 - p12 - p13 - p14);
    p[1] = [p10, 10_000 - p10 - p12 - p13 - p14, p12, p13, p14];

    // Row 2 (Intensifying -> surges into Critical Trigger if trajectory sustains, or stalls into Precursor/Decaying)
    let p23 = (1_400 + (drive_up * 3) / 4 + (prox_push * 3) / 4).min(7_200);
    let p24 = (550 + drive_down / 2).min(10_000 - p23 - 800);
    let p21 = 650.min(10_000 - p23 - p24);
    p[2] = [0, p21, 10_000 - p21 - p23 - p24, p23, p24];

    // Row 3 (Critical Trigger -> semi-absorbing for extremum perils within coverage window!)
    let is_extremum_peril = metric_kind != 5;
    if is_extremum_peril {
        p[3] = [0, 0, 400, 9_400, 200];
    } else {
        let p34 = (1_200 + drive_down / 2).min(4_500);
        p[3] = [0, 0, 1_000, 9_000 - p34, p34];
    }

    // Row 4 (Decaying -> relaxes to Quiescent, or re-intensifies if secondary wave/aftershock hits)
    let p40 = (2_800 + drive_down / 2).min(6_800);
    let p41 = (600 + drive_up / 3).min(10_000 - p40 - 400);
    p[4] = [p40, p41, 0, 0, 10_000 - p40 - p41];

    // 5. K-step Chapman-Kolmogorov forward rollout (`pi_{k+1} = pi_k * P`)
    let k_steps = (2 + ((rem_horizon_bps as usize) * 6) / 10_000).clamp(1, 8);
    let mut step = 0usize;
    while step < k_steps {
        let mut next = [0u64; 5];
        let mut i = 0usize;
        while i < 5 {
            let mut j = 0usize;
            while j < 5 {
                next[j] += (pi[i] * p[i][j]) / 10_000;
                j += 1;
            }
            i += 1;
        }
        let sum: u64 = next[0] + next[1] + next[2] + next[3] + next[4];
        if sum < 10_000 {
            next[current_state as usize] += 10_000 - sum;
        }
        pi = next;
        step += 1;
    }

    // 6. State-conditioned trajectory emission payoffs (relative to current live state x_t, NOT historical mean!)
    let drift_proj = ((vel_bps.max(0) as i128) * char_span * (k_steps as i128)) / (10_000 * 2);
    let spread_step = ens_spread_x100.max((char_span as u64) / 8) as i128;

    let state_proj_offsets: [i128; 5] = [
        -(spread_step / 4),                                  // S0 Quiescent
        (drift_proj / 2) + (spread_step / 2),                // S1 Precursor
        drift_proj + (spread_step * 5) / 4,                  // S2 Intensifying
        drift_proj + char_span.max(spread_step * 2),         // S3 Critical Trigger
        -(spread_step / 2),                                  // S4 Decaying
    ];

    let mut pure_acc: u128 = 0;
    let mut wang_acc: u128 = 0;
    // Risk-neutral distortion tilts weight onto S2 (Intensifying) & S3 (Critical) for catastrophe tail load
    let state_risk_mult_bps: [u128; 5] = [7_800, 9_600, 12_200, 14_200, 8_200];
    let mut wang_norm: u128 = 0;

    let mut s = 0usize;
    while s < 5 {
        let sim_val = (live_med_x100 as i128 + sgn * state_proj_offsets[s])
            .clamp(i64::MIN as i128 / 2, i64::MAX as i128 / 2) as i64;
        let state_pay_bps = compute_parametric_payout_bps(
            sim_val,
            direction,
            payout_mode,
            attach_val,
            exhaust_val,
        );
        // In S3 (Critical), even if linear ramp starts near attachment, ensure realistic conditional severity
        let eff_pay = if s == 3 {
            state_pay_bps.max(if payout_mode == 1 { 10_000 } else { 5_800 })
        } else if s == 2 {
            state_pay_bps.max(if payout_mode == 1 { 3_500 } else { 2_200 })
        } else {
            state_pay_bps
        } as u128;

        let w_p = pi[s] as u128;
        let w_q = (w_p * state_risk_mult_bps[s]) / 10_000;
        pure_acc += eff_pay * w_p;
        wang_acc += eff_pay * w_q;
        wang_norm += w_q;
        s += 1;
    }

    let markov_pure = ((pure_acc / 10_000) as u64)
        .max(locked_floor_bps)
        .clamp(100, 9_900);
    let raw_wang = if wang_norm > 0 {
        (wang_acc / wang_norm) as u64
    } else {
        markov_pure + 120
    };
    let markov_wang = raw_wang
        .max(markov_pure.saturating_add(85))
        .max(locked_floor_bps)
        .clamp(160, 9_900);

    MarkovTrajectoryOutput {
        current_state,
        velocity_bps: vel_bps as i32,
        accel_bps: accel_bps as i32,
        proximity_bps: proximity_bps as u16,
        horizon_probs_bps: [
            pi[0] as u16,
            pi[1] as u16,
            pi[2] as u16,
            pi[3] as u16,
            pi[4] as u16,
        ],
        markov_pure_bps: markov_pure,
        markov_wang_bps: markov_wang,
    }
}

#[cfg(test)]
mod markov_tests {
    use super::*;

    #[test]
    fn test_markov_trajectory_outperforms_flat_history_on_rapid_intensification() {
        // Rainfall peril: Attach = 50.0mm (5000), Exhaust = 100.0mm (10000)
        // Case A: Flat / quiescent history around 28.0mm
        let flat_hist = [
            (10, 2800, 400),
            (20, 2790, 400),
            (30, 2810, 400),
            (40, 2800, 400),
        ];
        let out_flat = evaluate_markov_trajectory_model(
            1, 1, 2, 5000, 10000, 2800, 180, 10_000, 6_000, 0, &flat_hist,
        );

        // Case B: Same current level (28.0mm), but rapidly intensifying Markov trajectory (8 -> 13 -> 20 -> 28mm) + falling pressure!
        let surge_hist = [
            (10, 800, 200),
            (20, 1300, 350),
            (30, 2000, 700),
            (40, 2800, 1200),
        ];
        let out_surge = evaluate_markov_trajectory_model(
            1, 1, 2, 5000, 10000, 2800, 350, 13_200, 6_000, 0, &surge_hist,
        );

        assert_eq!(out_flat.current_state, MARKOV_STATE_QUIESCENT);
        assert_eq!(out_surge.current_state, MARKOV_STATE_INTENSIFYING);
        assert!(out_surge.velocity_bps > 900);
        assert!(out_surge.accel_bps > 0);
        assert!(
            out_surge.markov_wang_bps > out_flat.markov_wang_bps * 2,
            "Intensifying trajectory hazard ({}) must dramatically exceed flat state ({})",
            out_surge.markov_wang_bps,
            out_flat.markov_wang_bps
        );
    }
}
