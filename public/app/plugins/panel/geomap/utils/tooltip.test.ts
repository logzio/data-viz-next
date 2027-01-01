import { MapBrowserEvent } from 'ol';
import Feature from 'ol/Feature';
import VectorLayer from 'ol/layer/Vector';

import { GeomapPanel } from '../GeomapPanel';
import { MapLayerState } from '../types';

import { pointerMoveListener } from './tooltip';

jest.mock('./layers', () => ({
  getMapLayerState: (layer: { __state?: unknown }) => layer.__state,
}));

function hoverOver(state: Partial<MapLayerState>) {
  const layer = Object.assign(new VectorLayer(), { __state: state });
  const panel = {
    layers: [],
    state: {},
    setState: jest.fn(),
    hoverPayload: {},
    hoverEvent: {},
    props: { eventBus: { publish: jest.fn() } },
    mapDiv: document.createElement('div'),
    map: {
      getEventPixel: () => [0, 0],
      getCoordinateFromPixel: () => [0, 0],
      forEachFeatureAtPixel: (
        pixel: number[],
        onFeature: (feature: Feature, hit: VectorLayer<never>) => void,
        options: { layerFilter: (hit: VectorLayer<never>) => boolean }
      ) => options.layerFilter(layer as never) && onFeature(new Feature(), layer as never),
    },
  } as unknown as GeomapPanel;

  return pointerMoveListener({ originalEvent: new MouseEvent('mousemove') } as MapBrowserEvent<MouseEvent>, panel);
}

describe('pointerMoveListener', () => {
  const options = { name: 'layer', type: 'geojson' };

  it('ignores the base map', () => {
    expect(hoverOver({ isBasemap: true, options })).toBe(false);
  });

  it('finds features of a data layer', () => {
    expect(hoverOver({ isBasemap: false, options })).toBe(true);
  });

  it('ignores a data layer with its tooltip turned off', () => {
    expect(hoverOver({ isBasemap: false, options: { ...options, tooltip: false } })).toBe(false);
  });
});
